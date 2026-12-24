package schema_test

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	statusReportRetentionStep        = "303"
	statusReportRetentionPredecessor = "d149e4ba168474615094e91536dbb36e65b137080e31fc4a638ac709261e2c05"
)

// Retention prunes status reports through one function. The application still
// cannot delete a report or a first receipt itself.
func TestStatusReportRetentionMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == statusReportRetentionStep })
	if index < 1 || current.Steps[index].FromDigest != statusReportRetentionPredecessor {
		t.Fatalf("missing status report retention transition %s", statusReportRetentionStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	seedLifetimeDroppedTallies(ctx, t, h)
	fingerprinttest.Apply(ctx, t, h, target)
	// The tally starts from the reports since the last full report of the
	// generation, and from nothing where no first receipt says otherwise.
	var tallies string
	if err := h.AdminPool().QueryRow(ctx, `SELECT string_agg(e.normalised_id||'='||i.dropped_tally, ',' ORDER BY e.normalised_id)
		FROM mdm_declaration_status_ingest i JOIN mdm_enrolments e ON e.id=i.enrolment_id`).Scan(&tallies); err != nil || tallies != "tally-bare=0,tally-receipts=5" {
		t.Fatalf("migrated dropped tallies = %q, err=%v", tallies, err)
	}
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	for _, function := range []string{
		"public.mdm_status_report_carries_certificates(jsonb)",
		"public.expired_mdm_declaration_status_reports(timestamptz)",
		"public.prune_mdm_declaration_status_reports(uuid[],timestamptz)",
		"public.restore_mdm_declaration_status_report(uuid,jsonb)",
	} {
		var mine, everyone bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT has_function_privilege('brewmdm_app',$1,'EXECUTE'),has_function_privilege('public',$1,'EXECUTE')`,
			function).Scan(&mine, &everyone); err != nil || !mine || everyone {
			t.Fatalf("%s: application=%v public=%v err=%v", function, mine, everyone, err)
		}
	}
	var deletes bool
	if err := h.AdminPool().QueryRow(ctx, `SELECT has_table_privilege('brewmdm_app','mdm_declaration_status_reports','DELETE') OR has_table_privilege('brewmdm_app','mdm_declaration_status_reports','UPDATE') OR has_table_privilege('brewmdm_app','mdm_c2_status_first_receipts','DELETE')`).Scan(&deletes); err != nil || deletes {
		t.Fatalf("direct delete=%v err=%v", deletes, err)
	}
}

// seedLifetimeDroppedTallies stores, without their other parents, two ingest
// rows as they were before the migration: one over first receipts of a full
// report that a later full report replaced, that later one and a partial report
// after it, and one with a tally that no receipt accounts for.
func seedLifetimeDroppedTallies(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	tx, err := h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, query, args...); err != nil {
			t.Fatalf("seed dropped tallies: %v", err)
		}
	}
	exec(`SET LOCAL session_replication_role = replica`)
	generation := uuid.New()
	enrol := func(name string) uuid.UUID {
		id := uuid.New()
		exec(`INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family, authentication_generation) VALUES ($1,'macOS','26.0','macos','Mac',$2)`, name, generation)
		exec(`INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1,$2,$2,'device','com.example.test','push-magic','aa',true,1,true)`, id, name)
		return id
	}
	ingest := func(enrolment, last uuid.UUID, lifetime int) {
		exec(`INSERT INTO mdm_declaration_status_ingest (enrolment_id,last_report_id,last_report_at,dropped_tally,authentication_generation) VALUES ($1,$2,clock_timestamp(),$3,$4)`, enrolment, last, lifetime, generation)
	}
	withReceipts := enrol("tally-receipts")
	var last uuid.UUID
	for _, report := range []struct {
		full         bool
		dropped, age int
	}{{true, 7, 3}, {true, 2, 2}, {false, 3, 1}} {
		last = uuid.New()
		exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,received_at,authentication_generation)
			VALUES ($1,$2,jsonb_build_object('FullReport',$3::boolean),sha256(convert_to($1::uuid::text,'UTF8')),clock_timestamp()-make_interval(days=>$4),$5)`, last, withReceipts, report.full, report.age, generation)
		exec(`INSERT INTO mdm_c2_status_first_receipts (report_id,enrolment_id,device_channel_id,authentication_generation,report_digest,first_received_at,signer_sha256,wire_sha256,canonical_sha256,parser_version,wire_disposition,dropped_tally,disposition)
			SELECT id,enrolment_id,'tally-receipts',authentication_generation,report_digest,received_at,report_digest,report_digest,report_digest,'brewmdm.c2-status-wire/v1','complete',$2,'dropped-projection' FROM mdm_declaration_status_reports WHERE id=$1`, last, report.dropped)
	}
	ingest(withReceipts, last, 99)
	ingest(enrol("tally-bare"), uuid.New(), 9)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
