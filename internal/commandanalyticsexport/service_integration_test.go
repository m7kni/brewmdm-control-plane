package commandanalyticsexport

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestExportPersistsBoundedScopedArtifactAndBulkReadReceipt(t *testing.T) {
	ctx := context.Background()
	harness := startCommandAnalyticsExportSchema(t)
	actor, wanted, unwanted, now := seedCommandAnalyticsExport(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	service.maximum, service.retention, service.now = 1, time.Hour, func() time.Time { return now }
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO command_analytics_export_artifacts
		(id, requested_by_user_id, format, applied_scope, maximum_rows, row_count, truncated, source_truncated, evidence_digest, content, created_at, expires_at)
		VALUES (gen_random_uuid(), $1, 'json', '{}', 1, 0, false, false, decode(repeat('00', 32), 'hex'), '{}', $2::timestamptz - interval '2 hours', $2::timestamptz - interval '1 hour')`, actor, now); err != nil {
		t.Fatal(err)
	}
	artifact, err := service.Export(ctx, actor.String(), Scope{DeviceIDs: []string{wanted.String(), wanted.String()}}, JSON)
	if err != nil {
		t.Fatal(err)
	}
	if artifact.RowCount != 1 || !artifact.Truncated || !artifact.SourceTruncated || artifact.MaximumRows != 1 || !artifact.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("artifact = %#v", artifact)
	}
	var document struct {
		Scope struct {
			DeviceIDs []string `json:"deviceIds"`
		} `json:"scope"`
		Rows []struct {
			DeviceID      string `json:"deviceId"`
			Subcommand    string `json:"subcommand"`
			ArgumentShape string `json:"argumentShape"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(artifact.Content, &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Scope.DeviceIDs) != 1 || document.Scope.DeviceIDs[0] != wanted.String() || len(document.Rows) != 1 || document.Rows[0].DeviceID != wanted.String() || document.Rows[0].Subcommand != "install" || document.Rows[0].ArgumentShape != "formula" || strings.Contains(string(artifact.Content), unwanted.String()) {
		t.Fatalf("artifact content = %s", artifact.Content)
	}
	wantDigest, err := hex.DecodeString(artifact.EvidenceDigest)
	if err != nil {
		t.Fatal(err)
	}
	var artifacts, receipts, expired int
	var persistedDigest, receiptDigest []byte
	var scope string
	err = harness.ApplicationPool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM command_analytics_export_artifacts WHERE id=$1 AND requested_by_user_id=$2 AND row_count=1 AND maximum_rows=1 AND truncated AND source_truncated AND expires_at=$3),
		       (SELECT count(*) FROM command_analytics_export_bulk_reads WHERE artifact_id=$1 AND actor_user_id=$2 AND row_count=1 AND maximum_rows=1 AND truncated AND source_truncated),
		       (SELECT count(*) FROM command_analytics_export_artifacts WHERE expires_at <= $4),
		       (SELECT evidence_digest FROM command_analytics_export_artifacts WHERE id=$1),
		       (SELECT evidence_digest FROM command_analytics_export_bulk_reads WHERE artifact_id=$1),
		       (SELECT applied_scope::text FROM command_analytics_export_bulk_reads WHERE artifact_id=$1)`, artifact.ID, actor, now.Add(time.Hour), now).Scan(&artifacts, &receipts, &expired, &persistedDigest, &receiptDigest, &scope)
	if err != nil {
		t.Fatal(err)
	}
	if artifacts != 1 || receipts != 1 || expired != 0 || string(persistedDigest) != string(wantDigest) || string(receiptDigest) != string(wantDigest) || !strings.Contains(scope, wanted.String()) || strings.Contains(scope, unwanted.String()) {
		t.Fatalf("artifacts=%d receipts=%d expired=%d scope=%s digests=%x/%x want=%x", artifacts, receipts, expired, scope, persistedDigest, receiptDigest, wantDigest)
	}
}

func startCommandAnalyticsExportSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	fragments := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		fragments[entry.Name()] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.BuildSQLOnly(fragments)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedCommandAnalyticsExport(ctx context.Context, t *testing.T, harness *testdb.Harness) (uuid.UUID, uuid.UUID, uuid.UUID, time.Time) {
	t.Helper()
	db := harness.ApplicationPool()
	now := time.Date(2026, time.August, 14, 12, 0, 0, 0, time.UTC)
	actor, wanted, unwanted := uuid.New(), uuid.New(), uuid.New()
	if _, err := db.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor, now); err != nil {
		t.Fatal(err)
	}
	for _, device := range []uuid.UUID{wanted, unwanted} {
		if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1, $2, 'test', 'active', $3, $4, 'macos', '/opt/homebrew')`, device, device.String(), actor, now); err != nil {
			t.Fatal(err)
		}
	}
	for index, subcommand := range []string{"install", "upgrade"} {
		start := now.Add(time.Duration(index) * time.Hour)
		if _, err := db.Exec(ctx, `INSERT INTO command_analytics_windows (device_id, window_started_at, window_ended_at, truncated, accepted_at) VALUES ($1,$2,$3,$4,$3)`, wanted, start, start.Add(time.Hour), index == 0); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `INSERT INTO command_analytics_counters (device_id, window_started_at, window_ended_at, subcommand, argument_shape, invocation_count, last_run_at) VALUES ($1,$2,$3,$4,'formula',1,$3)`, wanted, start, start.Add(time.Hour), subcommand); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(ctx, `INSERT INTO command_analytics_windows (device_id, window_started_at, window_ended_at, truncated, accepted_at) VALUES ($1,$2,$3,false,$3)`, unwanted, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO command_analytics_counters (device_id, window_started_at, window_ended_at, subcommand, argument_shape, invocation_count, last_run_at) VALUES ($1,$2,$3,'unwanted','formula',1,$3)`, unwanted, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return actor, wanted, unwanted, now
}
