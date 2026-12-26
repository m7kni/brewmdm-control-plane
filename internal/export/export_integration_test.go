package export

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMaterializedExportKeepsExactSourceFactsAfterCurrentStateAdvances(t *testing.T) {
	ctx := context.Background()
	harness := startExportSchema(t)
	actor, device, observation := seedExportInventory(ctx, t, harness)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	job, err := service.Create(ctx, actor.String(), "same-request", InstalledPackages)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if job.RowCount != 1 || job.SourceAt.IsZero() || !job.ExpiresAt.Equal(job.CreatedAt.Add(retention)) {
		t.Fatalf("job = %#v", job)
	}
	var auditEvents int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events event JOIN materialized_export_audit_events detail ON detail.export_id=event.subject_id WHERE event.event_type='export.materialized' AND event.actor_user_id=$1 AND detail.model='installed-packages' AND detail.filter_json='{}'::jsonb AND detail.row_count=1`, actor).Scan(&auditEvents); err != nil || auditEvents != 1 {
		t.Fatalf("materialized export audit events = %d, %v", auditEvents, err)
	}
	listed, err := service.List(ctx)
	if err != nil || len(listed) != 1 || listed[0].RequesterUserID != actor.String() || listed[0].Model != InstalledPackages || listed[0].State != Available {
		t.Fatalf("List() = %#v, %v", listed, err)
	}
	jsonArtifact, err := service.Open(ctx, actor.String(), job.ID, "json")
	if err != nil {
		t.Fatalf("Open(json) error = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_homebrew_inventory_current_packages SET facts = '{"linkedVersion":"2.0"}'::jsonb WHERE device_id = $1`, device); err != nil {
		t.Fatalf("advance current facts: %v", err)
	}
	var document struct {
		SourceAt time.Time `json:"sourceAt"`
		Rows     []struct {
			SourceObservationID string          `json:"sourceObservationId"`
			Facts               json.RawMessage `json:"facts"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(content(t, jsonArtifact), &document); err != nil {
		t.Fatalf("decode artifact: %v", err)
	}
	var facts struct {
		LinkedVersion string `json:"linkedVersion"`
	}
	if len(document.Rows) == 1 {
		if err := json.Unmarshal(document.Rows[0].Facts, &facts); err != nil {
			t.Fatalf("decode exported facts: %v", err)
		}
	}
	if !document.SourceAt.Equal(job.SourceAt) || len(document.Rows) != 1 || document.Rows[0].SourceObservationID != observation.String() || facts.LinkedVersion != "1.0" {
		t.Fatalf("artifact = %s", content(t, jsonArtifact))
	}
	csvArtifact, err := service.Open(ctx, actor.String(), job.ID, "csv")
	if err != nil || csvArtifact.ContentType != "text/csv" || len(content(t, csvArtifact)) == 0 {
		t.Fatalf("Open(csv) = %#v, %v", csvArtifact, err)
	}
	second, err := service.Create(ctx, actor.String(), "same-request", InstalledPackages)
	if err != nil || second.ID != job.ID {
		t.Fatalf("idempotent Create() = %#v, %v", second, err)
	}
	var downloads int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='export.downloaded' AND actor_user_id=$1 AND subject_id=$2`, actor, job.ID).Scan(&downloads); err != nil || downloads != 2 {
		t.Fatalf("download audit events = %d, %v", downloads, err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE materialized_export_jobs SET expires_at=created_at + interval '1 microsecond' WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	listed, err = service.List(ctx)
	if err != nil || len(listed) != 1 || listed[0].State != Expired {
		t.Fatalf("expired List() = %#v, %v", listed, err)
	}
	if _, err := service.Open(ctx, actor.String(), job.ID, "json"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired Open() error = %v", err)
	}
	// Extend the immutable-source test with the separate Devices-v2 DDM
	// projection. These are constructed status witnesses through real ingestion.
	channel, enrolment := "export-ddm-"+uuid.NewString(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, uuid.New(), channel, device); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(harness.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, enrolment, "export-test"); err != nil {
		t.Fatal(err)
	}
	signerDER := seedCanonicalStatusSigner(ctx, t, harness, channel)
	ingest := func(state string) {
		t.Helper()
		if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signerDER, Endpoint: "status", Data: []byte(`{"StatusItems":{"softwareupdate.install-state":"` + state + `"},"Errors":[]}`)}); err != nil {
			t.Fatal(err)
		}
	}
	ingest("prepared")
	devicesJob, err := service.Create(ctx, actor.String(), "devices-v2-immutable", Devices)
	if err != nil {
		t.Fatal(err)
	}
	devicesJSON, err := service.Open(ctx, actor.String(), devicesJob.ID, "json")
	if err != nil {
		t.Fatal(err)
	}
	var devicesDoc struct {
		Version string                       `json:"schemaVersion"`
		Rows    []map[string]json.RawMessage `json:"rows"`
	}
	if json.Unmarshal(content(t, devicesJSON), &devicesDoc) != nil || devicesDoc.Version != "brewmdm.materialized-export/v2" || len(devicesDoc.Rows) != 1 {
		t.Fatal("Devices-v2 envelope missing")
	}
	var ddm struct {
		ID       string `json:"enrolmentId"`
		Document struct {
			Version int `json:"schemaVersion"`
			Items   []struct {
				Name   string     `json:"statusItem"`
				Value  string     `json:"value"`
				Report *string    `json:"reportId"`
				At     *time.Time `json:"observedAt"`
			} `json:"items"`
		} `json:"deviceFacts"`
	}
	if json.Unmarshal(devicesDoc.Rows[0]["ddmFacts"], &ddm) != nil || ddm.ID != enrolment.String() || ddm.Document.Version != statusfacts.SchemaVersionV6 {
		t.Fatalf("export DDM projection is not the Mac view (version %d, want %d): %s", ddm.Document.Version, statusfacts.SchemaVersionV6, devicesDoc.Rows[0]["ddmFacts"])
	}
	// The export presents what a read presents: every typed item belongs to the
	// Mac subscription, none of the iOS-only items.
	macItems := declarative.StatusItemsForTarget(mdmschema.Target{OS: "macOS", Platform: "macos"})
	for _, item := range ddm.Document.Items {
		if !slices.Contains(macItems, item.Name) {
			t.Fatalf("export carries %s, which a Mac never subscribes to", item.Name)
		}
		if strings.HasPrefix(item.Name, "passcode.") || item.Name == "mdm.is-shared-ipad" || item.Name == "mdm.is-return-to-service" {
			t.Fatalf("export carries the iOS-only item %s", item.Name)
		}
	}
	if v6, err := statusfacts.DefinitionsForVersion(statusfacts.SchemaVersionV6); err != nil || len(ddm.Document.Items) != len(v6) {
		t.Fatalf("export carries %d typed items, the Mac view has %d (%v)", len(ddm.Document.Items), len(v6), err)
	}
	var report uuid.UUID
	var applied time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT report_id,observed_at FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='softwareupdate.install-state'`, enrolment).Scan(&report, &applied); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range ddm.Document.Items {
		if item.Name == "softwareupdate.install-state" {
			found = true
			if item.Value != "prepared" || item.Report == nil || *item.Report != report.String() || item.At == nil || !item.At.Equal(applied) {
				t.Fatal("export source provenance changed")
			}
		}
	}
	if !found {
		t.Fatal("software-update item absent")
	}
	devicesCSV, err := service.Open(ctx, actor.String(), devicesJob.ID, "csv")
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(bytes.NewReader(content(t, devicesCSV))).ReadAll()
	if err != nil || len(records) != 2 || records[0][len(records[0])-4] != "ddmFacts" {
		t.Fatal("Devices-v2 CSV column missing")
	}
	var csvDDM, jsonDDM any
	if json.Unmarshal([]byte(records[1][len(records[1])-4]), &csvDDM) != nil || json.Unmarshal(devicesDoc.Rows[0]["ddmFacts"], &jsonDDM) != nil {
		t.Fatal("DDM values malformed")
	}
	csvEncoded, _ := json.Marshal(csvDDM)
	jsonEncoded, _ := json.Marshal(jsonDDM)
	if !bytes.Equal(csvEncoded, jsonEncoded) {
		t.Fatal("formats used different DDM projections")
	}
	ingest("installing")
	frozenJSON, err := service.Open(ctx, actor.String(), devicesJob.ID, "json")
	if err != nil || !bytes.Equal(content(t, frozenJSON), content(t, devicesJSON)) {
		t.Fatal("later status changed JSON artifact")
	}
	frozenCSV, err := service.Open(ctx, actor.String(), devicesJob.ID, "csv")
	if err != nil || !bytes.Equal(content(t, frozenCSV), content(t, devicesCSV)) {
		t.Fatal("later status changed CSV artifact")
	}
}

func TestDevicesExportReadsFactsInPages(t *testing.T) {
	ctx := context.Background()
	harness := startExportSchema(t)
	db := harness.ApplicationPool()
	const fleet = 257 // More than two 128-endpoint pages.
	const channel = "synthetic-export-page-boundary"
	at := time.Date(2026, time.August, 11, 12, 0, 0, 0, time.UTC)
	actor := uuid.New()
	enrolment := uuid.MustParse("00000000-0000-0000-0001-000000000001")
	exec := func(t *testing.T, query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(t, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor)
	// Same-name revoked endpoints exercise the UUID tie-breaker across pages.
	// UUID 1 sorts last by name, and UUID 130 is the first row on page two.
	exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,last_seen_at,revoked_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
		SELECT ('00000000-0000-0000-0000-' || lpad(i::text,12,'0'))::uuid,
			CASE WHEN i=1 THEN 'z-synthetic' ELSE 'a-synthetic' END,'test',
			CASE WHEN i=130 THEN 'active' ELSE 'revoked' END,$1::timestamptz,$1,CASE WHEN i<>130 THEN $1 END,$2::uuid,'macos','/opt/homebrew'
		FROM generate_series(1,$3::integer) AS series(i)`, at, actor, fleet)
	exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
		VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel)
	exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)
		VALUES($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, enrolment, channel)
	if err := declarative.NewPostgresEngine(db, false).Enable(ctx, enrolment, "export-page-test"); err != nil {
		t.Fatal(err)
	}
	exec(t, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
		VALUES($1,$2,$3,'verified','verified','{}',decode(repeat('ab',32),'hex'),$4)`, uuid.New(), channel, syntheticExportDeviceID(130), at)

	trace := &deviceExportFactsTrace{}
	config := db.Config()
	config.ConnConfig.Tracer = trace
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(traced.Close)

	t.Run("in_budget", func(t *testing.T) {
		var gotJSON, gotCSV []byte
		err := withTx(ctx, traced, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL TIME ZONE 'UTC'`); err != nil {
				return err
			}
			service, err := NewService(traced)
			if err != nil {
				return err
			}
			// A job with a fixed source time, so that the bytes can be compared.
			id := uuid.New()
			if _, err := tx.Exec(ctx, `INSERT INTO materialized_export_jobs
				(id, created_by_user_id, idempotency_digest, model, source_at, row_count, created_at, expires_at)
				VALUES ($1, $2, decode(repeat('cd',32),'hex'), 'devices', $3, 0, $3, $3::timestamptz + interval '7 days')`, id, actor, at); err != nil {
				return err
			}
			count, err := service.materialize(ctx, tx, id, at, Devices)
			if err != nil {
				return err
			}
			if count != fleet {
				return fmt.Errorf("export row count = %d, want %d", count, fleet)
			}
			for format, target := range map[string]*[]byte{"json": &gotJSON, "csv": &gotCSV} {
				if err := tx.QueryRow(ctx, `SELECT string_agg(content, ''::bytea ORDER BY part) FROM materialized_export_artifacts
					WHERE export_id = $1 AND format = $2`, id, format).Scan(target); err != nil {
					return err
				}
			}
			// The refusal below expects no export to be left behind.
			_, err = tx.Exec(ctx, `DELETE FROM materialized_export_jobs WHERE id = $1`, id)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		wantJSON, wantCSV := expectedDevicesExport(t, at, enrolment, fleet)
		if !bytes.Equal(gotJSON, wantJSON) || !bytes.Equal(gotCSV, wantCSV) {
			t.Fatalf("Devices-v2 bytes changed: JSON SHA-256 %x (want %x); CSV SHA-256 %x (want %x)",
				sha256.Sum256(gotJSON), sha256.Sum256(wantJSON), sha256.Sum256(gotCSV), sha256.Sum256(wantCSV))
		}
		t.Logf("Devices-v2 JSON SHA-256 %x; CSV SHA-256 %x", sha256.Sum256(gotJSON), sha256.Sum256(gotCSV))
		if want := []int{128, 128, 1}; !slices.Equal(trace.sizes, want) {
			t.Errorf("typed-fact batch sizes = %v, want %v", trace.sizes, want)
		}
	})

	t.Run("over_budget", func(t *testing.T) {
		trace.sizes = nil
		// The first row alone overflows a 10 MiB artifact limit.
		first := syntheticExportDeviceID(2)
		observation := uuid.New()
		exec(t, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
			VALUES($1,$2,$3,$3,decode(repeat('ab',32),'hex'),jsonb_build_object('synthetic',repeat('x',11*1024*1024)))`, observation, first, at)
		exec(t, `INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,$3,$3)`, first, observation, at)
		service, err := NewService(traced, WithLimits(adminapi.ExportLimits{PartBytes: 4 << 20, ArtifactBytes: 10 << 20}))
		if err != nil {
			t.Fatal(err)
		}
		job, err := service.Create(ctx, actor.String(), "synthetic-over-budget", Devices)
		if !errors.Is(err, ErrTooLarge) || err.Error() != ErrTooLarge.Error() || job != (Job{}) {
			t.Fatalf("oversized export = (%+v, %v), want no job and ErrTooLarge", job, err)
		}
		if jobs, err := service.List(ctx); err != nil || len(jobs) != 0 {
			t.Fatalf("refusal left jobs: %v, %v", jobs, err)
		}
		if want := []int{128}; !slices.Equal(trace.sizes, want) {
			t.Errorf("typed-fact batch sizes before budget refusal = %v, want %v", trace.sizes, want)
		}
	})
}

type deviceExportFactsTrace struct{ sizes []int }

func (trace *deviceExportFactsTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "mdm_enrolment_device_facts") {
		var ids []uuid.UUID
		if len(data.Args) > 0 {
			ids, _ = data.Args[0].([]uuid.UUID)
		}
		trace.sizes = append(trace.sizes, len(ids))
	}
	return ctx
}

func (*deviceExportFactsTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func syntheticExportDeviceID(i int) string {
	return fmt.Sprintf("00000000-0000-0000-0000-%012d", i)
}

func expectedDevicesExport(t *testing.T, at time.Time, enrolment uuid.UUID, fleet int) ([]byte, []byte) {
	t.Helper()
	columns := []string{"deviceId", "name", "placement", "authorityStatus", "liveness", "lastSeenAt", "variant", "createdAt", "revokedAt", "sourceObservationId", "factCollectedAt", "facts", "homebrewHealth", "ddmFacts", "platform", "factsState", "ddmFactsState"}
	records := [][]string{append([]string{"sourceAt"}, columns...)}
	rows := make([]map[string]any, 0, fleet)
	macItems := declarative.StatusItemsForTarget(mdmschema.Target{OS: "macOS", Platform: "macos"})
	unreported, _ := statusfacts.PlatformView(statusfacts.Unreported(), macItems)
	encode := func(value any) []byte {
		t.Helper()
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	pgTimestamp := at.Format("2006-01-02T15:04:05-07:00")
	for pos := range fleet {
		i := (pos+1)%fleet + 1 // IDs 2..fleet, then ID 1.
		row := map[string]any{
			"deviceId": syntheticExportDeviceID(i), "name": "a-synthetic", "placement": nil, "authorityStatus": "revoked",
			"liveness": nil, "lastSeenAt": pgTimestamp, "variant": "test", "createdAt": pgTimestamp, "revokedAt": pgTimestamp,
			"sourceObservationId": nil, "factCollectedAt": nil, "facts": nil, "ddmFacts": nil, "homebrewHealth": nil,
			"platform": "macos", "factsState": "not_collected", "ddmFactsState": "not_collected",
		}
		if i == 1 {
			row["name"] = "z-synthetic"
		}
		if i == 130 {
			row["authorityStatus"], row["liveness"], row["revokedAt"] = "active", "never-seen", nil
			row["ddmFacts"] = statusfacts.EnrolmentFacts{EnrolmentID: enrolment.String(), DeviceFacts: unreported}
			// Correlated but never reported: only the synthetic document exists.
			row["ddmFactsState"] = "not_collected"
			// The linked agent has never checked in. Its creation timestamp
			// is not evidence for the reporting rule.
			row["homebrewHealth"] = json.RawMessage(`{"policyVersion":3,"rules":[{"ruleId":"agent-reporting","state":"unknown","reason":"fact-missing"},{"ruleId":"homebrew-policy-conformance","state":"unknown","reason":"reference-missing"},{"ruleId":"critical-vulnerabilities","state":"unknown","reason":"fact-missing"},{"ruleId":"homebrew-current","state":"switched-off","reason":"switched-off"}]}`)
		}
		rows = append(rows, row)
		record := []string{at.Format(time.RFC3339Nano)}
		for _, column := range columns {
			record = append(record, string(encode(row[column])))
		}
		records = append(records, record)
	}
	var wantCSV bytes.Buffer
	if err := csv.NewWriter(&wantCSV).WriteAll(records); err != nil {
		t.Fatal(err)
	}
	wantJSON := encode(struct {
		Version  string           `json:"schemaVersion"`
		Model    string           `json:"model"`
		SourceAt time.Time        `json:"sourceAt"`
		Rows     []map[string]any `json:"rows"`
	}{"brewmdm.materialized-export/v2", "devices", at, rows})
	return wantJSON, wantCSV.Bytes()
}

func startExportSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	var source appschema.Source
	fragment, err := os.ReadFile("../../db/schema/PLACEHOLDER_mdm_device_facts_v2.sql")
	if os.IsNotExist(err) {
		source, err = dbschema.Source()
	} else if err == nil {
		files := fstest.MapFS{}
		paths, globErr := filepath.Glob("../../db/schema/*.sql")
		if globErr != nil {
			t.Fatal(globErr)
		}
		for _, path := range paths {
			name := filepath.Base(path)
			if name == "PLACEHOLDER_mdm_device_facts_v2.sql" {
				continue
			}
			data, readErr := os.ReadFile(path) // #nosec G304 -- fixed test-owned schema glob.
			if readErr != nil {
				t.Fatal(readErr)
			}
			files[name] = &fstest.MapFile{Data: data}
		}
		if _, exists := files["999_mdm_device_facts_v2.sql"]; exists {
			t.Fatal("duplicate virtual schema key")
		}
		files["999_mdm_device_facts_v2.sql"] = &fstest.MapFile{Data: fragment}
		source, err = appschema.Build(files)
	}
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedExportInventory(ctx context.Context, t *testing.T, harness *testdb.Harness) (uuid.UUID, uuid.UUID, uuid.UUID) {
	t.Helper()
	db := harness.ApplicationPool()
	at := time.Date(2026, time.August, 11, 12, 0, 0, 0, time.UTC)
	actor, device, observation := uuid.New(), uuid.New(), uuid.New()
	if _, err := db.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor, at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'test-device', 'test', 'active', $2, $3, 'macos', '/opt/homebrew')`, device, at, actor); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("inventory"))
	if _, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) VALUES ($1, $2, 'gzip', 1, $3)`, device, digest[:], at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome) VALUES ($1, $2, $3, $3, $3, $3, 'test', 'test', 'hash', $4, true, 'baseline')`, device, observation, at, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts) VALUES ($1, 'formula', 'homebrew/core', 'example', $2, $3, '{"linkedVersion":"1.0"}')`, device, observation, at); err != nil {
		t.Fatal(err)
	}
	return actor, device, observation
}

// Construct a parseable channel-associated signer, not device-recorded evidence.
func seedCanonicalStatusSigner(ctx context.Context, t *testing.T, h *testdb.Harness, channel string) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	return der
}

// A Linux endpoint has no MDM channel and no frozen device-facts shape, so its
// facts are not applicable; a Mac that has simply not reported them is not
// collected. A macOS-shaped reading stored against a Linux endpoint is withheld.
func TestDevicesExportSeparatesNotApplicableFromNotCollected(t *testing.T) {
	ctx := context.Background()
	harness := startExportSchema(t)
	db := harness.ApplicationPool()
	at := time.Date(2026, time.August, 11, 12, 0, 0, 0, time.UTC)
	actor := uuid.New()
	if _, err := db.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor, at); err != nil {
		t.Fatal(err)
	}
	type seeded struct {
		id       uuid.UUID
		platform string
		facts    bool
	}
	fleet := map[string]seeded{
		"a-mac-reported": {uuid.New(), "macos", true},
		"b-mac-silent":   {uuid.New(), "macos", false},
		"c-linux":        {uuid.New(), "linux", true},
	}
	for name, endpoint := range fleet {
		prefix := "/opt/homebrew"
		if endpoint.platform == "linux" {
			prefix = "/home/linuxbrew/.linuxbrew"
		}
		if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, $2, 'test', 'active', $3, $4, $5, $6)`, endpoint.id, name, at, actor, endpoint.platform, prefix); err != nil {
			t.Fatal(err)
		}
		if !endpoint.facts {
			continue
		}
		observation := uuid.New()
		reading := `{"hashRevision":"brewmdm.device-facts/v1","collectedAt":"2026-08-11T12:00:00Z","operatingSystem":{"name":"macOS","version":"15.6","build":"24G84"},"hardware":{"modelIdentifier":"Mac15,6","marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":null},"runtime":{},"security":{}}`
		if _, err := db.Exec(ctx, `INSERT INTO device_fact_observations (id,device_id,collected_at,accepted_at,content_digest,facts) VALUES ($1,$2,$3,$3,$4,$5::jsonb)`, observation, endpoint.id, at, func() []byte { digest := sha256.Sum256([]byte(observation.String())); return digest[:] }(), reading); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `INSERT INTO device_fact_heads (device_id,observation_id,collected_at,accepted_at) VALUES ($1,$2,$3,$3)`, endpoint.id, observation, at); err != nil {
			t.Fatal(err)
		}
	}
	service, err := NewService(db)
	if err != nil {
		t.Fatal(err)
	}
	job, err := service.Create(ctx, actor.String(), "platform-states", Devices)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := service.Open(ctx, actor.String(), job.ID, "json")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Rows []map[string]json.RawMessage `json:"rows"`
	}
	if err := json.Unmarshal(content(t, artifact), &document); err != nil || len(document.Rows) != 3 {
		t.Fatalf("rows = %d, err = %v", len(document.Rows), err)
	}
	want := map[string]struct {
		platform, facts, ddm string
		factsPresent         bool
	}{
		"a-mac-reported": {"macos", "collected", "not_collected", true},
		"b-mac-silent":   {"macos", "not_collected", "not_collected", false},
		"c-linux":        {"linux", "not_applicable", "not_applicable", false},
	}
	for _, row := range document.Rows {
		var name, platform, factsState, ddmState string
		for key, target := range map[string]*string{"name": &name, "platform": &platform, "factsState": &factsState, "ddmFactsState": &ddmState} {
			if err := json.Unmarshal(row[key], target); err != nil {
				t.Fatalf("row %s: %v", key, err)
			}
		}
		expected := want[name]
		if platform != expected.platform || factsState != expected.facts || ddmState != expected.ddm {
			t.Fatalf("%s: platform=%s facts=%s ddm=%s; want %+v", name, platform, factsState, ddmState, expected)
		}
		if present := string(row["facts"]) != "null"; present != expected.factsPresent {
			t.Fatalf("%s: facts present = %v, want %v (a Linux endpoint never exports a macOS-only reading)", name, present, expected.factsPresent)
		}
		if string(row["ddmFacts"]) != "null" {
			t.Fatalf("%s: ddmFacts = %s, want null for an endpoint with no MDM correlation", name, row["ddmFacts"])
		}
	}
	csvArtifact, err := service.Open(ctx, actor.String(), job.ID, "csv")
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(bytes.NewReader(content(t, csvArtifact))).ReadAll()
	if err != nil || len(records) != 4 || !slices.Equal(records[0][len(records[0])-3:], []string{"platform", "factsState", "ddmFactsState"}) {
		t.Fatalf("CSV header = %v, err = %v", records[0], err)
	}
	if got := records[3][len(records[3])-3:]; !slices.Equal(got, []string{`"linux"`, `"not_applicable"`, `"not_applicable"`}) {
		t.Fatalf("Linux CSV states = %v", got)
	}
}

// A correlated Mac whose projection is missing, or belongs to an earlier
// authentication generation, is served as the synthetic all-unreported
// document. That is not collected; only a current projection is.
func TestDevicesExportDDMStateFollowsProjectionAvailability(t *testing.T) {
	ctx := context.Background()
	harness := startExportSchema(t)
	db := harness.ApplicationPool()
	at := time.Date(2026, time.August, 11, 12, 0, 0, 0, time.UTC)
	actor := uuid.New()
	if _, err := db.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor, at); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(db, false).WithStatusSubscriptionsEnabled(true)
	want := map[string]string{}
	for _, mac := range []struct {
		name, state   string
		ingest, stale bool
	}{
		{"a-never-reported", "not_collected", false, false},
		{"b-stale-generation", "not_collected", true, true},
		{"c-current", "collected", true, false},
	} {
		device, channel, enrolment := uuid.New(), "export-state-"+uuid.NewString(), uuid.New()
		want[mac.name] = mac.state
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, $2, 'test', 'active', $3, $4, 'macos', '/opt/homebrew')`, []any{device, mac.name, at, actor}},
			{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, []any{channel}},
			{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, []any{enrolment, channel}},
			{`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, []any{uuid.New(), channel, device}},
		} {
			if _, err := db.Exec(ctx, statement.sql, statement.args...); err != nil {
				t.Fatal(err)
			}
		}
		if err := engine.Enable(ctx, enrolment, "export-test"); err != nil {
			t.Fatal(err)
		}
		if mac.ingest {
			signer := seedCanonicalStatusSigner(ctx, t, harness, channel)
			if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signer, Endpoint: "status", Data: []byte(`{"StatusItems":{"softwareupdate.install-state":"prepared"},"Errors":[]}`)}); err != nil {
				t.Fatal(err)
			}
		}
		if mac.stale {
			if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel); err != nil {
				t.Fatal(err)
			}
		}
	}
	service, err := NewService(db)
	if err != nil {
		t.Fatal(err)
	}
	job, err := service.Create(ctx, actor.String(), "ddm-availability", Devices)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := service.Open(ctx, actor.String(), job.ID, "json")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Rows []map[string]json.RawMessage `json:"rows"`
	}
	if err := json.Unmarshal(content(t, artifact), &document); err != nil || len(document.Rows) != 3 {
		t.Fatalf("rows = %d, err = %v", len(document.Rows), err)
	}
	got := map[string]string{}
	for _, row := range document.Rows {
		var name, state string
		if json.Unmarshal(row["name"], &name) != nil || json.Unmarshal(row["ddmFactsState"], &state) != nil {
			t.Fatalf("malformed row %v", row)
		}
		got[name] = state
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("JSON ddmFactsState = %v, want %v", got, want)
	}
	csvArtifact, err := service.Open(ctx, actor.String(), job.ID, "csv")
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(bytes.NewReader(content(t, csvArtifact))).ReadAll()
	if err != nil || len(records) != 4 {
		t.Fatalf("CSV records = %d, err = %v", len(records), err)
	}
	gotCSV := map[string]string{}
	for _, record := range records[1:] {
		gotCSV[strings.Trim(record[2], `"`)] = strings.Trim(record[len(record)-1], `"`)
	}
	if !reflect.DeepEqual(gotCSV, want) {
		t.Fatalf("CSV ddmFactsState = %v, want %v", gotCSV, want)
	}
}

// The devices export carries the Homebrew health rule results of the posture
// verdict that reads the endpoint, and null where no verdict does.
func TestDevicesExportCarriesHomebrewRuleResults(t *testing.T) {
	ctx := context.Background()
	harness := startExportSchema(t)
	actor, agent, alone := uuid.New(), uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor); err != nil {
		t.Fatal(err)
	}
	for id, name := range map[uuid.UUID]string{agent: "a-agent", alone: "b-alone"} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, id, name, actor); err != nil {
			t.Fatal(err)
		}
	}
	channel := "homebrew-health"
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','27.0','macos','Mac',gen_random_uuid())`, []any{channel}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,topic,push_magic,token_hex,token_update_tally,last_seen_at) VALUES (gen_random_uuid(),$1,$1,'device',true,false,'topic','magic','aa',1,clock_timestamp())`, []any{channel}},
		{`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES (gen_random_uuid(),$1,$2,'verified','verified','{}'::jsonb,decode(repeat('ab',32),'hex'),clock_timestamp())`, []any{channel, agent}},
		{`UPDATE managed_endpoints SET last_seen_at=seen.at, first_authoritative_activity_at=seen.at
			FROM (SELECT clock_timestamp()-interval '8 days' AS at) seen WHERE id=$1`, []any{agent}},
	} {
		if _, err := harness.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	job, err := service.Create(ctx, actor.String(), uuid.NewString(), Devices)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := service.Open(ctx, actor.String(), job.ID, "json")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Rows []struct {
			Name           string          `json:"name"`
			HomebrewHealth json.RawMessage `json:"homebrewHealth"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(content(t, artifact), &document); err != nil || len(document.Rows) != 2 {
		t.Fatalf("rows = %+v, %v", document.Rows, err)
	}
	const want = `{"policyVersion":3,"rules":[{"ruleId":"agent-reporting","state":"non-compliant","reason":"value-mismatch"},{"ruleId":"homebrew-policy-conformance","state":"unknown","reason":"reference-missing"},{"ruleId":"critical-vulnerabilities","state":"unknown","reason":"fact-missing"},{"ruleId":"homebrew-current","state":"switched-off","reason":"switched-off"}]}`
	if got := string(document.Rows[0].HomebrewHealth); got != want {
		t.Fatalf("agent row = %s", got)
	}
	if got := string(document.Rows[1].HomebrewHealth); got != "null" {
		t.Fatalf("an endpoint no verdict reads = %s", got)
	}
	csvArtifact, err := service.Open(ctx, actor.String(), job.ID, "csv")
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(bytes.NewReader(content(t, csvArtifact))).ReadAll()
	if err != nil || len(records) != 3 {
		t.Fatalf("CSV = %v, %v", records, err)
	}
	column := slices.Index(records[0], "homebrewHealth")
	if column < 0 || records[1][column] != want || records[2][column] != "null" {
		t.Fatalf("CSV homebrewHealth column %d: %v", column, records)
	}
}
