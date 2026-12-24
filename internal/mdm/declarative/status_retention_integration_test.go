package declarative

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type statusRetentionPolicy struct{}

func (statusRetentionPolicy) Window(retention.Class) (time.Duration, bool) {
	return 30 * 24 * time.Hour, true
}

// Two reports to a batch, so a run that prunes more has to take another.
func (statusRetentionPolicy) BatchSize(retention.Class) (int, bool) { return 2, true }

type statusRetentionAudit struct{}

func (statusRetentionAudit) AppendRetentionMaintenance(context.Context, pgx.Tx, retention.AuditRecord) error {
	return nil
}

// Past the raw evidence window, a report nothing reads any more goes. The latest
// full report and every report a current value came from stay.
func TestRawEvidenceRetentionPrunesSupersededStatusReports(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	send := func(build string, full bool, extra string) {
		t.Helper()
		report := fmt.Sprintf(`{"StatusItems":{"device.operating-system.build-version":%q%s},"Errors":[],"FullReport":%t}`, build, extra, full)
		if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
			t.Fatal(err)
		}
	}
	age := func() {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_declaration_status_reports SET received_at=received_at-interval '40 days' WHERE enrolment_id=$1 AND received_at>clock_timestamp()-interval '1 day'`, enrolmentID); err != nil {
			t.Fatal(err)
		}
	}
	builds := func() []string {
		t.Helper()
		rows, err := harness.ApplicationPool().Query(ctx, `SELECT report->'StatusItems'->>'device.operating-system.build-version' FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND report<>'{}'::jsonb ORDER BY 1`, enrolmentID)
		if err != nil {
			t.Fatal(err)
		}
		kept, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return kept
	}
	stored := func() (reports, receipts int) {
		t.Helper()
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1),(SELECT count(*) FROM mdm_c2_status_first_receipts WHERE enrolment_id=$1)`, enrolmentID).Scan(&reports, &receipts); err != nil {
			t.Fatal(err)
		}
		return reports, receipts
	}

	// Only the latest-full rule can keep "latest-full", and only the certificate
	// list rule can keep "certificate-list": later partials take away every value
	// they supplied.
	send("superseded-full", true, "")
	send("latest-full", true, `,"package.list":[{"identifier":"gone"}]`)
	// Nothing later touches package.list[keep], so its value still names this one.
	send("kept-value", false, `,"package.list":[{"identifier":"keep"}]`)
	send("certificate-list", false, `,"security.certificate.list":[{"identifier":"gone","_removed":true}]`)
	send("entry-removed", false, `,"package.list":[{"identifier":"gone","_removed":true}]`)
	send("superseded-partial", false, "")
	age()
	// Nothing reads "young" once "fresh" supersedes it: only its age keeps it.
	send("young", false, "")
	send("fresh", false, "")

	result := sweep(ctx, t, harness)
	if kept, want := builds(), []string{"certificate-list", "fresh", "kept-value", "latest-full", "young"}; !slices.Equal(kept, want) || result.AffectedCount() != 3 {
		t.Fatalf("kept %v affected=%d, want %v affected=3", kept, result.AffectedCount(), want)
	}

	// An emptied report is not pruned a second time.
	if again := sweep(ctx, t, harness); again.AffectedCount() != 0 {
		t.Fatalf("a second run pruned %d emptied reports", again.AffectedCount())
	}

	// An emptied report sent again is the report already seen: no new row, and
	// it is current again with its body and its receipt.
	reports, receipts := stored()
	send("superseded-partial", false, "")
	if again, receiptsAgain := stored(); again != reports || receiptsAgain != receipts+1 {
		t.Fatalf("replayed report: reports %d->%d receipts %d->%d, want the same row and its receipt back", reports, again, receipts, receiptsAgain)
	}
	if kept, want := builds(), []string{"certificate-list", "fresh", "kept-value", "latest-full", "superseded-partial", "young"}; !slices.Equal(kept, want) {
		t.Fatalf("kept %v after the replay, want %v with its body restored", kept, want)
	}
}

// Kept reports stay at the front of the queue. A run passes over whole pages of
// them to reach an expired report behind.
func TestStatusReportRetentionReachesPastKeptReports(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	send := func(report string) {
		t.Helper()
		if err := serveStatus(ctx, t, engine, enrolmentID, report); err != nil {
			t.Fatal(err)
		}
	}
	// Each of these supplies a list entry nothing later touches. The policy takes
	// two reports to a batch, so 45 are more than two pages.
	for i := range 45 {
		send(fmt.Sprintf(`{"StatusItems":{"package.list":[{"identifier":"keep-%d"}]},"Errors":[],"FullReport":false}`, i))
	}
	send(`{"StatusItems":{"device.operating-system.build-version":"superseded"},"Errors":[],"FullReport":false}`)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_declaration_status_reports SET received_at=received_at-interval '40 days' WHERE enrolment_id=$1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	send(`{"StatusItems":{"device.operating-system.build-version":"current"},"Errors":[],"FullReport":false}`)
	if result := sweep(ctx, t, harness); result.AffectedCount() != 1 {
		t.Fatalf("pruned %d reports, want the one behind the kept reports", result.AffectedCount())
	}
}

// sweep runs raw evidence retention once, under a new run id.
func sweep(ctx context.Context, t *testing.T, harness *testdb.Harness) retention.Result {
	t.Helper()
	result, err := retention.NewService(harness.ApplicationPool(), statusRetentionAudit{}).Run(ctx, retention.RunInput{RunID: uuid.NewString(), Class: retention.RawInventoryEvidence, Policy: statusRetentionPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// Only the body a row's digest was taken from comes back, and only to an emptied
// row.
func TestStatusReportRestoreAcceptsOnlyThePrunedBody(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"device.operating-system.build-version":"old"},"Errors":[],"FullReport":false}`); err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	var original string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id,report::text FROM mdm_declaration_status_reports WHERE enrolment_id=$1`, enrolmentID).Scan(&id, &original); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_declaration_status_reports SET received_at=received_at-interval '40 days' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"device.operating-system.build-version":"new"},"Errors":[],"FullReport":false}`); err != nil {
		t.Fatal(err)
	}
	if result := sweep(ctx, t, harness); result.AffectedCount() != 1 {
		t.Fatalf("pruned %d reports, want the superseded one", result.AffectedCount())
	}
	restore := func(body string) (restored bool, stored string) {
		t.Helper()
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT restore_mdm_declaration_status_report($1,$2::jsonb)`, id, body).Scan(&restored); err != nil {
			t.Fatal(err)
		}
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT report::text FROM mdm_declaration_status_reports WHERE id=$1`, id).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		return restored, stored
	}
	if restored, stored := restore(`{"StatusItems":{},"Errors":[]}`); restored || stored != `{}` {
		t.Fatalf("another body: restored=%t stored=%s", restored, stored)
	}
	if restored, stored := restore(original); !restored || stored != original {
		t.Fatalf("the pruned body: restored=%t stored=%s", restored, stored)
	}
	if restored, stored := restore(original); restored || stored != original {
		t.Fatalf("a row that is not empty: restored=%t stored=%s", restored, stored)
	}
}

// Ingestion names a report as a source under the device's channel lock, so a
// held channel is passed over.
func TestStatusReportRetentionLeavesALockedChannel(t *testing.T) {
	t.Parallel()
	ctx, harness, engine, enrolmentID := statusEngine(t)
	for _, build := range []string{"old", "new"} {
		if err := serveStatus(ctx, t, engine, enrolmentID, fmt.Sprintf(`{"StatusItems":{"device.operating-system.build-version":%q},"Errors":[],"FullReport":false}`, build)); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_declaration_status_reports SET received_at=received_at-interval '40 days' WHERE enrolment_id=$1 AND received_at>clock_timestamp()-interval '1 day'`, enrolmentID); err != nil {
			t.Fatal(err)
		}
	}
	holder, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Rollback(context.Background()) })
	if acquired, err := mdmboundary.TryLockDeviceChannel(ctx, holder, "declarative-engine"); err != nil || !acquired {
		t.Fatalf("hold the channel lock: acquired=%t err=%v", acquired, err)
	}
	if result := sweep(ctx, t, harness); result.AffectedCount() != 0 {
		t.Fatalf("pruned %d reports of a locked channel", result.AffectedCount())
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if result := sweep(ctx, t, harness); result.AffectedCount() != 1 {
		t.Fatalf("pruned %d reports after the lock was released, want 1", result.AffectedCount())
	}
}

// Each report here is old, partial and named by exactly one kind of stored state.
// It is kept, and only that name keeps it: take the name away and it alone is
// listed for pruning.
func TestStatusReportRetentionKeepsEveryNamedReport(t *testing.T) {
	t.Parallel()
	ctx, harness, _, enrolmentID := statusEngine(t)
	// Rows are seeded without their other parents, which the rule never reads.
	tx, err := harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	exec(`SET LOCAL session_replication_role = replica`)
	report := func(name string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,received_at,authentication_generation)
			SELECT $1,e.id,body,sha256(convert_to(body::text,'UTF8')),clock_timestamp()-interval '40 days',d.authentication_generation
			FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id, jsonb_build_object('Name',$3::text) body WHERE e.id=$2`, id, enrolmentID, name)
		return id
	}
	fact, lastReport, lastApplied := report("fact"), report("ingest-last"), report("ingest-applied")
	typedApplied, typedValue, certificate := report("typed-applied"), report("typed-value"), report("certificate")
	expiry, expiryPositive := report("expiry"), report("expiry-positive")
	owned, migration, system, cohort := report("ownership"), report("migration"), report("os"), report("cohort")

	exec(`INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'package.list','package.list[keep]','{}',clock_timestamp(),$2)`, enrolmentID, fact)
	exec(`INSERT INTO mdm_declaration_status_ingest (enrolment_id,last_report_id,last_report_at,last_applied_report_id) VALUES ($1,$2,clock_timestamp(),$3)`, enrolmentID, lastReport, lastApplied)
	exec(`INSERT INTO mdm_enrolment_device_facts (enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at) VALUES ($1,1,jsonb_build_object('schemaVersion',1,'source',$3::text),$2,clock_timestamp())`, enrolmentID, typedApplied, typedValue.String())
	exec(`INSERT INTO mdm_device_certificates (enrolment_id,source,item_key,state,report_id,observed_at) VALUES ($1,'declarative','one','unreadable',$2,clock_timestamp())`, enrolmentID, certificate)
	exec(`INSERT INTO mdm_device_certificate_expiry_receipts (enrolment_id,source,item_key,receipt_id,observed_at,last_positive_receipt_id,last_positive_at) VALUES ($1,'declarative','one',$2,clock_timestamp(),$3,clock_timestamp()-interval '1 hour')`, enrolmentID, expiry, expiryPositive)
	exec(`INSERT INTO mdm_app_management_ownership (enrolment_id,bundle_identifier,declaration_identifier,authentication_generation,report_id,confirmed_at) VALUES ($1,'com.example.app','declaration',gen_random_uuid(),$2,clock_timestamp())`, enrolmentID, owned)
	exec(`INSERT INTO mdm_ade_managed_migrations (challenge_sha256,apple_deadline,declaration_receipt_id) VALUES (sha256('retention'::bytea),clock_timestamp(),$1)`, migration)
	exec(`INSERT INTO mdm_device_os_observations (device_channel_id,os_version,observed_at,authentication_generation,source_kind,source_id) SELECT device_channel_id,'26.0',clock_timestamp(),gen_random_uuid(),'ddm_status',$2 FROM mdm_enrolments WHERE id=$1`, enrolmentID, system)
	exec(`INSERT INTO mdm_cohort_outbox (id,revision_id,enrolment_id,authentication_generation,desired_present,state,updated_at,workload_id,observation_report_id) VALUES (gen_random_uuid(),gen_random_uuid(),$1,gen_random_uuid(),true,'pending',clock_timestamp(),gen_random_uuid(),$2)`, enrolmentID, cohort)

	expired := func() []uuid.UUID {
		t.Helper()
		rows, err := tx.Query(ctx, `SELECT id FROM expired_mdm_declaration_status_reports(clock_timestamp()-interval '30 days')`)
		if err != nil {
			t.Fatal(err)
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	if ids := expired(); len(ids) != 0 {
		t.Fatalf("named reports listed for pruning: %v", ids)
	}
	// A caller that names a kept report to the function gets nothing.
	var pruned int64
	if err := tx.QueryRow(ctx, `SELECT prune_mdm_declaration_status_reports(ARRAY[$1::uuid],clock_timestamp()-interval '30 days')`, fact).Scan(&pruned); err != nil || pruned != 0 {
		t.Fatalf("pruned %d fact-named reports, err=%v", pruned, err)
	}

	for _, name := range []struct {
		held   uuid.UUID
		remove string
	}{
		{fact, `UPDATE mdm_declaration_status_facts SET report_id=gen_random_uuid()`},
		{lastReport, `UPDATE mdm_declaration_status_ingest SET last_report_id=gen_random_uuid()`},
		{lastApplied, `UPDATE mdm_declaration_status_ingest SET last_applied_report_id=NULL`},
		{typedApplied, `UPDATE mdm_enrolment_device_facts SET last_applied_report_id=gen_random_uuid()`},
		{typedValue, `UPDATE mdm_enrolment_device_facts SET device_facts='{"schemaVersion":1}'`},
		{certificate, `UPDATE mdm_device_certificates SET report_id=gen_random_uuid()`},
		{expiry, `UPDATE mdm_device_certificate_expiry_receipts SET receipt_id=gen_random_uuid()`},
		{expiryPositive, `UPDATE mdm_device_certificate_expiry_receipts SET last_positive_receipt_id=gen_random_uuid()`},
		{owned, `UPDATE mdm_app_management_ownership SET report_id=gen_random_uuid()`},
		{migration, `UPDATE mdm_ade_managed_migrations SET declaration_receipt_id=NULL`},
		{system, `UPDATE mdm_device_os_observations SET source_id=gen_random_uuid()`},
		{cohort, `UPDATE mdm_cohort_outbox SET observation_report_id=NULL`},
	} {
		exec(`SAVEPOINT without_name`)
		exec(name.remove)
		if ids := expired(); !slices.Equal(ids, []uuid.UUID{name.held}) {
			t.Fatalf("after %s the listed reports are %v, want only %s", name.remove, ids, name.held)
		}
		exec(`ROLLBACK TO SAVEPOINT without_name`)
	}

	// The last statement: a refusal ends the transaction.
	if _, err := tx.Exec(ctx, `SELECT prune_mdm_declaration_status_reports(ARRAY[$1::uuid],clock_timestamp()-interval '23 hours')`, fact); err == nil {
		t.Fatal("a cutoff under one day was accepted")
	}
}
