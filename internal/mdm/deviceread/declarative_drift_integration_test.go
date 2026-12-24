package deviceread

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// driftQueryCounter traces real database calls at the connection edge.
type driftQueryCounter struct{ count atomic.Int64 }

func (counter *driftQueryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}
func (*driftQueryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

const driftManifest = `{"Declarations":{"Activations":[],"Configurations":[{"Identifier":"com.example.sent","ServerToken":"one"}],"Assets":[],"Management":[]},"DeclarationsToken":"token"}`
const driftEmptyManifest = `{"Declarations":{"Activations":[],"Configurations":[],"Assets":[],"Management":[]},"DeclarationsToken":"token"}`

func driftReported(token, valid string, active bool) string {
	return fmt.Sprintf(`{"configurations":[{"identifier":"com.example.sent","server-token":%q,"active":%t,"valid":%q}]}`, token, active, valid)
}

type driftSeed struct {
	platform, model string
	enabled         bool
	manifest        string // empty: no manifest row
	reported        string // empty: no reported fact
	staleReport     bool   // the report belongs to an earlier authentication generation
	assign          bool
}

// seedDriftEnrolment writes one device and enrolment and returns the enrolment id.
func seedDriftEnrolment(ctx context.Context, t *testing.T, pool *pgxpool.Pool, index int, seed driftSeed, assignment uuid.UUID) uuid.UUID {
	t.Helper()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	channel := fmt.Sprintf("drift-verdict-device-%d", index)
	id := uuid.New()
	os, osVersion := "macOS", "27.0"
	if seed.platform == "ios" {
		os, osVersion = "iOS", "26.0"
	}
	exec(`INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,$2,$3,$4,$5,gen_random_uuid())`, channel, os, osVersion, seed.platform, seed.model)
	if seed.enabled {
		exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, id, channel)
	} else {
		exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device',false,0,true)`, id, channel)
	}
	if seed.manifest != "" {
		exec(`INSERT INTO mdm_enrolment_declaration_manifests (enrolment_id,declarations_token,manifest,manifest_generation) VALUES ($1,'token',$2::jsonb,1)`, id, seed.manifest)
	}
	if seed.assign {
		exec(`INSERT INTO mdm_declaration_assignments (id,declaration_id,enrolment_id) VALUES (gen_random_uuid(),$1,$2)`, assignment, id)
	}
	if seed.reported != "" {
		report := uuid.New()
		exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,sha256($3::bytea),(SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$4 AND NOT $5))`, report, id, id.String(), channel, seed.staleReport)
		exec(`INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'management.declarations','management.declarations',$2::jsonb,clock_timestamp(),$3)`, id, seed.reported, report)
		exec(`INSERT INTO mdm_declaration_status_ingest (enrolment_id,last_report_id,last_report_at) VALUES ($1,$2,clock_timestamp())`, id, report)
	}
	return id
}

func seedDriftDeclaration(ctx context.Context, t *testing.T, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declarations (id,declaration_class,declaration_type,identifier) VALUES ($1,'configuration','com.apple.configuration.passcode.settings','com.example.drift-verdict')`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func driftChannelDrift(ctx context.Context, t *testing.T, pool *pgxpool.Pool, id uuid.UUID) string {
	t.Helper()
	var channelID string
	if err := pool.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, id).Scan(&channelID); err != nil {
		t.Fatal(err)
	}
	var result MDMDeclarative
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		result, err = readMDMDeclarative(ctx, tx, channelID, 10)
		return err
	}); err != nil || len(result.Channels) != 1 {
		t.Fatalf("device evidence read: %v %#v", err, result)
	}
	return result.Channels[0].Drift
}

func readDriftPages(ctx context.Context, t *testing.T, pool *pgxpool.Pool, pageItems uint64) (map[string]MacOSDriftVerdict, []int) {
	t.Helper()
	verdicts := map[string]MacOSDriftVerdict{}
	sizes := []int{}
	cursor := uuid.Nil
	for pageNumber := 0; pageNumber < 50; pageNumber++ {
		var page MacOSDriftVerdictPage
		if err := store.WithTx(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			var err error
			page, err = ReadMacOSDriftVerdicts(ctx, tx, cursor, pageItems)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if uint64(len(page.Items)) > pageItems {
			t.Fatalf("page of %d exceeds bound %d", len(page.Items), pageItems)
		}
		sizes = append(sizes, len(page.Items))
		for _, item := range page.Items {
			if _, duplicate := verdicts[item.EnrolmentID]; duplicate {
				t.Fatalf("enrolment %s on two pages", item.EnrolmentID)
			}
			verdicts[item.EnrolmentID] = item
		}
		if page.NextCursor == nil {
			return verdicts, sizes
		}
		cursor = uuid.MustParse(*page.NextCursor)
	}
	t.Fatal("paging did not end")
	return nil, nil
}

// The fleet verdict is computed from the device evidence drift derivation: for
// every active macOS enrolment it equals the device read's channel drift
// (converged reads in-sync), except that a Mac with nothing assigned and nothing
// sent is not-targeted. An unreported channel never reads in-sync, and only
// active macOS enrolments are listed.
func TestMacOSDriftVerdictsMatchDeviceEvidenceDrift(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	declaration := seedDriftDeclaration(ctx, t, pool)
	cases := []struct {
		name string
		seed driftSeed
		want string
	}{
		{"matched report", driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftManifest, reported: driftReported("one", "valid", true), assign: true}, DriftVerdictInSync},
		{"stale token", driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftManifest, reported: driftReported("two", "valid", true), assign: true}, DriftVerdictDrifting},
		{"invalid", driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftManifest, reported: driftReported("one", "invalid", true), assign: true}, DriftVerdictDrifting},
		{"inactive", driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftManifest, reported: driftReported("one", "valid", false), assign: true}, DriftVerdictDrifting},
		{"sent but absent from the report", driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftManifest, reported: `{}`, assign: true}, DriftVerdictDrifting},
		{"reported but not sent", driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftEmptyManifest, reported: driftReported("one", "valid", true)}, DriftVerdictDrifting},
		{"assigned, never reported", driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftManifest, assign: true}, DriftVerdictUnreported},
		{"matched report from an earlier generation", driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftManifest, reported: driftReported("one", "valid", true), staleReport: true, assign: true}, DriftVerdictUnreported},
		{"unreadable report", driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftManifest, reported: `[1]`, assign: true}, DriftVerdictUnreported},
		{"nothing assigned or sent, reported", driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftEmptyManifest, reported: `{}`}, DriftVerdictNotTargeted},
		{"nothing assigned or sent, no manifest, never reported", driftSeed{platform: "macos", model: "Mac", enabled: true}, DriftVerdictNotTargeted},
		{"assigned but no manifest yet", driftSeed{platform: "macos", model: "Mac", enabled: true, assign: true}, DriftVerdictUnreported},
	}
	ids := make([]uuid.UUID, len(cases))
	for index, tc := range cases {
		ids[index] = seedDriftEnrolment(ctx, t, pool, index, tc.seed, declaration)
	}
	// Excluded rows: a disabled Mac and an iPhone, both otherwise matched.
	excluded := []uuid.UUID{
		seedDriftEnrolment(ctx, t, pool, 100, driftSeed{platform: "macos", model: "Mac", enabled: false, manifest: driftManifest, reported: driftReported("one", "valid", true), assign: true}, declaration),
		seedDriftEnrolment(ctx, t, pool, 101, driftSeed{platform: "ios", model: "iPhone", enabled: true, manifest: driftManifest, reported: driftReported("one", "valid", true), assign: true}, declaration),
	}
	// Page size 5 forces three pages over twelve rows.
	verdicts, sizes := readDriftPages(ctx, t, pool, 5)
	if len(sizes) != 3 || sizes[0] != 5 || sizes[1] != 5 || sizes[2] != 2 {
		t.Fatalf("page sizes %v, want [5 5 2]", sizes)
	}
	for _, id := range excluded {
		if _, listed := verdicts[id.String()]; listed {
			t.Fatalf("inactive or non-macOS enrolment %s listed", id)
		}
	}
	if len(verdicts) != len(cases) {
		t.Fatalf("listed %d enrolments, want %d", len(verdicts), len(cases))
	}
	for index, tc := range cases {
		got, listed := verdicts[ids[index].String()]
		if !listed || got.Verdict != tc.want || got.Channel != "device" {
			t.Fatalf("%s: verdict %+v, want %s", tc.name, got, tc.want)
		}
		drift := driftChannelDrift(ctx, t, pool, ids[index])
		// Match the device evidence: converged is in-sync, the other words are kept.
		expected := map[string]string{"converged": DriftVerdictInSync, "drifting": DriftVerdictDrifting, "unreported": DriftVerdictUnreported}[drift]
		if tc.want != DriftVerdictNotTargeted && got.Verdict != expected {
			t.Fatalf("%s: verdict %s but device evidence drift is %s", tc.name, got.Verdict, drift)
		}
		if tc.want == DriftVerdictNotTargeted && (drift == "drifting" || got.AssignedCount != 0) {
			t.Fatalf("%s: not-targeted with drift %s and %d assigned", tc.name, drift, got.AssignedCount)
		}
		if drift == "unreported" && got.Verdict == DriftVerdictInSync {
			t.Fatalf("%s: unreported read as in-sync", tc.name)
		}
		if tc.seed.assign && got.AssignedCount != 1 {
			t.Fatalf("%s: assignedCount %d", tc.name, got.AssignedCount)
		}
		// lastReportAt follows the same current-generation rule as the device read.
		wantReport := tc.seed.reported != "" && !tc.seed.staleReport
		if (got.LastReportAt != nil) != wantReport {
			t.Fatalf("%s: lastReportAt %v, want present=%t", tc.name, got.LastReportAt, wantReport)
		}
	}
}

// One statement serves a page, whatever the population: the fleet read must not
// fan out into a query per device.
func TestMacOSDriftVerdictsUseOneQueryWhateverThePopulation(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	declaration := seedDriftDeclaration(ctx, t, pool)
	config := pool.Config()
	counter := &driftQueryCounter{}
	config.ConnConfig.Tracer = counter
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer traced.Close()
	trips := func(pageItems uint64) (int, int64) {
		t.Helper()
		tx, err := traced.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		counter.count.Store(0)
		page, readErr := ReadMacOSDriftVerdicts(ctx, tx, uuid.Nil, pageItems)
		count := counter.count.Load()
		if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
			t.Fatal(rollbackErr)
		}
		if readErr != nil {
			t.Fatal(readErr)
		}
		return len(page.Items), count
	}
	seed := driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftManifest, reported: driftReported("one", "valid", true), assign: true}
	next := 0
	populate := func(count int) {
		for ; count > 0; count-- {
			seedDriftEnrolment(ctx, t, pool, next, seed, declaration)
			next++
		}
	}
	populate(1)
	oneItems, oneTrips := trips(50)
	populate(29)
	manyItems, manyTrips := trips(50)
	if oneItems != 1 || manyItems != 30 {
		t.Fatalf("pages held %d and %d rows, want 1 and 30", oneItems, manyItems)
	}
	if oneTrips != manyTrips || manyTrips != 1 {
		t.Fatalf("query count grew with the population: %d for 1 device, %d for 30, want 1 for both", oneTrips, manyTrips)
	}
}

// declarationDrift and the device evidence builder must agree for every
// manifest and report shape, and an unreported channel must never map to in-sync.
func TestDeclarationDriftEqualsDeviceEvidenceBuilder(t *testing.T) {
	manifests := map[string]string{
		"none":   "",
		"empty":  driftEmptyManifest,
		"one":    driftManifest,
		"broken": `{`,
	}
	reports := map[string]string{
		"none":       "",
		"empty":      `{}`,
		"null":       `null`,
		"matched":    driftReported("one", "valid", true),
		"stale":      driftReported("two", "valid", true),
		"invalid":    driftReported("one", "invalid", true),
		"inactive":   driftReported("one", "valid", false),
		"unexpected": `{"configurations":[{"identifier":"com.example.other","server-token":"x","active":true,"valid":"valid"}]}`,
		"unreadable": `[1]`,
	}
	for manifestName, manifest := range manifests {
		for reportName, reported := range reports {
			for _, assigned := range []int{0, 1} {
				name := fmt.Sprintf("manifest %s report %s assigned %d", manifestName, reportName, assigned)
				channel, buildErr := buildMDMDeclarativeChannel(uuid.New(), "device", nil, nil, true, false, nil, mdmschema.Target{}, json.RawMessage(`{}`), nil, json.RawMessage(manifest), nil, nil, nil, assigned, json.RawMessage(reported))
				drift, sent, err := declarationDrift(json.RawMessage(manifest), json.RawMessage(reported))
				if (buildErr != nil) != (err != nil) {
					t.Fatalf("%s: builder error %v, derivation error %v", name, buildErr, err)
				}
				if err != nil {
					continue
				}
				if channel.Drift != drift {
					t.Fatalf("%s: builder drift %q, derivation %q", name, channel.Drift, drift)
				}
				verdict := driftVerdict(drift, assigned, sent)
				if drift == "unreported" && verdict == DriftVerdictInSync {
					t.Fatalf("%s: unreported read as in-sync", name)
				}
				if drift == "drifting" && verdict != DriftVerdictDrifting {
					t.Fatalf("%s: drifting read as %s", name, verdict)
				}
			}
		}
	}
}
