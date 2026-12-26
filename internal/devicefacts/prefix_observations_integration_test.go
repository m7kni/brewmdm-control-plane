package devicefacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/lifecycledeadline"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// factsV2Bytes is a complete facts v2 document in the protocol's wire shape.
// It is built as text so the test exercises the receiver on exact bytes.
func factsV2Bytes(collectedAt time.Time, pair string) []byte {
	document := `{"hashRevision":"brewmdm.device-facts/v2","collectedAt":"` + collectedAt.UTC().Format(time.RFC3339) + `",` +
		`"operatingSystem":{"name":"macOS","version":"26.1","build":"25B78"},` +
		`"hardware":{"modelIdentifier":"Mac15,6","marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":"SERIAL"},` +
		`"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},` +
		`"security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null}`
	if pair != "" {
		document += `,"homebrewPrefixObservations":` + pair
	}
	return []byte(document + "}")
}

func TestReportPersistsFactsV2PrefixObservationsAndFlagsDualPrefix(t *testing.T) {
	ctx := context.Background()
	harness := startSchema(t)
	token, deviceID := seedAuthority(ctx, t, harness)
	db := harness.ApplicationPool()
	owner := seedOwnerSession(ctx, t, harness)
	service := NewService(db)
	collectedAt := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	raw := factsV2Bytes(collectedAt, `{"optHomebrew":"present","usrLocal":"present"}`)

	committed, err := service.Report(ctx, endpoint.SessionTokenDigest(token), raw)
	if err != nil || committed.Status != "committed" || !committed.BecameCurrent {
		t.Fatalf("Report(v2 with usrLocal present) = %#v, %v", committed, err)
	}
	var revision, pair string
	var digest []byte
	if err := db.QueryRow(ctx, `SELECT facts ->> 'hashRevision', facts -> 'homebrewPrefixObservations', content_digest FROM device_fact_observations WHERE id = $1`, committed.ObservationID).Scan(&revision, &pair, &digest); err != nil {
		t.Fatal(err)
	}
	wantDigest := sha256.Sum256(raw)
	if revision != "brewmdm.device-facts/v2" || pair != `{"usrLocal": "present", "optHomebrew": "present"}` || !bytes.Equal(digest, wantDigest[:]) {
		t.Fatalf("persisted revision=%q pair=%q digest=%x", revision, pair, digest)
	}
	replayed, err := service.Report(ctx, endpoint.SessionTokenDigest(token), raw)
	if err != nil || replayed.Status != "replayed" || replayed.ObservationID != committed.ObservationID || !replayed.AcceptedAt.Equal(committed.AcceptedAt) {
		t.Fatalf("replayed Report() = %#v, %v", replayed, err)
	}
	current := currentJSON(ctx, t, service, deviceID)
	if current["observationId"] != committed.ObservationID || !strings.Contains(current["facts"].(string), `"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"}`) || !strings.Contains(current["facts"].(string), `"hashRevision":"brewmdm.device-facts/v2"`) {
		t.Fatalf("current facts = %#v", current)
	}
	drift := prefixDriftJSON(ctx, t, db, owner)
	affected, _ := drift["affectedDevices"].([]any)
	if drift["status"] != "supported" || len(affected) != 1 {
		t.Fatalf("prefix drift after dual-prefix report = %#v", drift)
	}
	row := affected[0].(map[string]any)
	observation, _ := row["observation"].(map[string]any)
	if row["id"] != deviceID.String() || observation["observationId"] != committed.ObservationID || observation["freshness"] != "current" {
		t.Fatalf("affected row = %#v", row)
	}
	if got, _ := json.Marshal(observation["homebrewPrefixObservations"]); string(got) != `{"optHomebrew":"present","usrLocal":"present"}` {
		t.Fatalf("affected row pair = %s", got)
	}

	// A newer v1 report is still accepted and replaces the whole head: the
	// earlier positive pair is retained history, not current evidence.
	newer, err := service.Report(ctx, endpoint.SessionTokenDigest(token), factBytes(t, collectedAt.Add(30*time.Second), "26.1"))
	if err != nil || newer.Status != "committed" || !newer.BecameCurrent {
		t.Fatalf("Report(newer v1) = %#v, %v", newer, err)
	}
	current = currentJSON(ctx, t, service, deviceID)
	if strings.Contains(current["facts"].(string), "homebrewPrefixObservations") || !strings.Contains(current["facts"].(string), `"hashRevision":"brewmdm.device-facts/v1"`) {
		t.Fatalf("current facts after newer v1 = %#v", current)
	}
	drift = prefixDriftJSON(ctx, t, db, owner)
	affected, _ = drift["affectedDevices"].([]any)
	unknown, _ := drift["unknownDevices"].([]any)
	if len(affected) != 0 || len(unknown) != 1 || unknown[0].(map[string]any)["observation"].(map[string]any)["observationId"] != newer.ObservationID {
		t.Fatalf("prefix drift after newer v1 = %#v", drift)
	}
	var retained int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM device_fact_observations WHERE device_id = $1 AND facts ? 'homebrewPrefixObservations'`, deviceID).Scan(&retained); err != nil || retained != 1 {
		t.Fatalf("retained prefix observations = %d, %v", retained, err)
	}
}

func TestReportRefusesMalformedFactsRevisionsAndPairs(t *testing.T) {
	ctx := context.Background()
	harness := startSchema(t)
	token, _ := seedAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool())
	at := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	v1WithPair := bytes.Replace(factsV2Bytes(at, `{"optHomebrew":"present","usrLocal":"absent"}`), []byte(`facts/v2`), []byte(`facts/v1`), 1)
	unknownRevision := bytes.Replace(factsV2Bytes(at, ""), []byte(`facts/v2`), []byte(`facts/v999`), 1)
	for name, raw := range map[string][]byte{
		"v1 with pair":     v1WithPair,
		"unknown revision": unknownRevision,
		"null pair":        factsV2Bytes(at, `null`),
		"missing side":     factsV2Bytes(at, `{"optHomebrew":"present"}`),
		"unknown state":    factsV2Bytes(at, `{"optHomebrew":"present","usrLocal":"maybe"}`),
		"extra key":        factsV2Bytes(at, `{"optHomebrew":"present","usrLocal":"absent","path":"/usr/local"}`),
		"duplicate side":   factsV2Bytes(at, `{"optHomebrew":"absent","optHomebrew":"present","usrLocal":"absent"}`),
		"case folded key":  bytes.Replace(factsV2Bytes(at, ""), []byte(`"hashRevision"`), []byte(`"HashRevision"`), 1),
	} {
		if result, err := service.Report(ctx, endpoint.SessionTokenDigest(token), raw); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Report(%s) = %#v, %v; want ErrInvalidInput", name, result, err)
		}
	}
	var observations int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_fact_observations`).Scan(&observations); err != nil || observations != 0 {
		t.Fatalf("observations after refusals = %d, %v", observations, err)
	}
	// A v2 document without the pair is still v2, and is accepted.
	if result, err := service.Report(ctx, endpoint.SessionTokenDigest(token), factsV2Bytes(at, "")); err != nil || result.Status != "committed" {
		t.Fatalf("Report(v2 without pair) = %#v, %v", result, err)
	}
}

func currentJSON(ctx context.Context, t *testing.T, service *Service, deviceID uuid.UUID) map[string]any {
	t.Helper()
	current, err := service.currentForDevice(ctx, deviceID.String())
	if err != nil {
		t.Fatalf("currentForDevice() = %v", err)
	}
	encoded, err := json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(encoded, &result); err != nil {
		t.Fatal(err)
	}
	// Keep the facts member as the exact owner-response text it marshals to.
	var facts struct {
		Facts json.RawMessage `json:"facts"`
	}
	if err := json.Unmarshal(encoded, &facts); err != nil {
		t.Fatal(err)
	}
	result["facts"] = string(facts.Facts)
	return result
}

func prefixDriftJSON(ctx context.Context, t *testing.T, pool *pgxpool.Pool, owner auth.Session) map[string]any {
	t.Helper()
	report, err := lifecycledeadline.NewService(pool, 10).Report(ctx, owner)
	if err != nil {
		t.Fatalf("lifecycle Report() = %v", err)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		PrefixDrift map[string]any `json:"prefixDrift"`
	}
	if err := json.Unmarshal(encoded, &result); err != nil {
		t.Fatal(err)
	}
	return result.PrefixDrift
}

func seedOwnerSession(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	tokenDigest := sha256.Sum256([]byte("prefix-owner-token"))
	csrfDigest := sha256.Sum256([]byte("prefix-owner-csrf"))
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity','infinity')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}
