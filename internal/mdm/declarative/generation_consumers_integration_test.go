package declarative

import (
	"strings"
	"testing"
	"time"

	"context"
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// seedCapabilityReport gives direct stored-capability fixtures the synthetic
// accepted report provenance now required by real readers. It does not run a
// production mutation or advance ingest/model cursors as a side effect.
func seedCapabilityReport(ctx context.Context, t *testing.T, h *testdb.Harness, id uuid.UUID) uuid.UUID {
	t.Helper()
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=COALESCE(authentication_generation,gen_random_uuid()) WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id); err != nil {
		t.Fatal(err)
	}
	report := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $2,e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256($2::uuid::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, id, report); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT id,'management.client-capabilities','management.client-capabilities',ddm_client_capabilities,$2,clock_timestamp() FROM mdm_enrolments WHERE id=$1 ON CONFLICT(enrolment_id,path) DO UPDATE SET value=EXCLUDED.value,report_id=EXCLUDED.report_id,observed_at=EXCLUDED.observed_at`, id, report); err != nil {
		t.Fatal(err)
	}
	assertCapabilityReport(ctx, t, h, id, report)
	return report
}

// Assert the fixture witness independently of the status report under test.
func assertCapabilityReport(ctx context.Context, t *testing.T, h *testdb.Harness, id, report uuid.UUID) {
	t.Helper()
	var valid bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM mdm_declaration_status_facts capability
 JOIN mdm_declaration_status_reports report ON report.id=capability.report_id AND report.enrolment_id=capability.enrolment_id
 JOIN mdm_enrolments enrolment ON enrolment.id=capability.enrolment_id
 WHERE capability.enrolment_id=$1 AND capability.report_id=$2 AND capability.path='management.client-capabilities'
 AND capability.value=enrolment.ddm_client_capabilities
 AND report.report->'StatusItems'->'management.client-capabilities'=capability.value
 AND `+statusfacts.CurrentGenerationFactPredicate("capability")+`)`, id, report).Scan(&valid); err != nil || !valid {
		t.Fatalf("fixture capability witness current/owned/value-bound=%v err=%v", valid, err)
	}
}

// Exercise manifest recomputation through its real mutation boundary, retaining
// the enrolment and capability document across a device authentication rotation.
func TestManifestCapabilitiesRequireCurrentReport(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	const report = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}}},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, id, report); err != nil {
		t.Fatal(err)
	}
	request := SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.current-capabilities", Payload: []byte(`{"Echo":"value"}`), EnrolmentIDs: []uuid.UUID{id}}
	declaration, err := engine.Save(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	expect := func(want bool) {
		t.Helper()
		var manifest string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, id).Scan(&manifest); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(manifest, request.Identifier) != want {
			t.Fatalf("manifest capability admission=%v want=%v: %s", !want, want, manifest)
		}
	}
	expect(true)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='declarative-engine'`); err != nil {
		t.Fatal(err)
	}
	// An operator mutation keeps a listed revision until there is current
	// evidence. It does not use the old report to admit any unlisted revision.
	if err := engine.Assign(ctx, declaration, id); err != nil {
		t.Fatal(err)
	}
	expect(true)
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.operating-system.version":"26.0"},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	if err := engine.Assign(ctx, declaration, id); err != nil {
		t.Fatal(err)
	}
	expect(true)
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":[]}}}},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	expect(false)
	if err := serveStatus(ctx, t, engine, id, report); err != nil {
		t.Fatal(err)
	}
	expect(true)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=NULL WHERE device_channel_id='declarative-engine'`); err != nil {
		t.Fatal(err)
	}
	if err := engine.Assign(ctx, declaration, id); err != nil {
		t.Fatal(err)
	}
	expect(true)
	// A present zero UUID is a generation, not NULL legacy attribution.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id='declarative-engine'`, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, id, report); err != nil {
		t.Fatal(err)
	}
	expect(true)
}

func TestAgentPackageCapabilitiesRequireCurrentReport(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	const report = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.package"],"activations":["com.apple.activation.simple"]}}}},"Errors":[]}`
	apply := func() {
		t.Helper()
		if err := serveStatus(ctx, t, engine, id, report); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(want bool) {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = engine.SaveAgentPackageTx(ctx, tx, scope, id, uuid.New(), nil, "https://example.invalid/manifest")
		if want && err != nil || !want && !errors.Is(err, ErrAgentPackageReserved) {
			t.Fatalf("agent package admission err=%v want=%v", err, want)
		}
	}
	apply()
	expect(true)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='declarative-engine'`); err != nil {
		t.Fatal(err)
	}
	expect(false)
	apply()
	expect(true)
}

func TestIngestFailureDoesNotCrossAuthenticationGeneration(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.operating-system.version":"26.0"},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	failed := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_declaration_status_ingest SET manifest_recompute_failed_at=$2 WHERE enrolment_id=$1`, id, failed); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.operating-system.version":"26.1"},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	var got *time.Time
	read := func() {
		t.Helper()
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT manifest_recompute_failed_at FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if got == nil || !got.Equal(failed) {
		t.Fatalf("same-generation failure lost: %v", got)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='declarative-engine'`); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.operating-system.version":"26.2"},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	read()
	if got != nil {
		t.Fatalf("new-generation partial report revived old failure: %v", got)
	}
	// Exercise the generated producer directly for a fresh failure in the new
	// generation; a reset must not discard an explicitly supplied new failure.
	var params mdmdb.UpsertMDMDeclarationStatusIngestParams
	params.EnrolmentID = pgconv.ZeroToNullUUID(id)
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT last_report_id,authentication_generation FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, id).Scan(&params.LastReportID, &params.AuthenticationGeneration); err != nil {
		t.Fatal(err)
	}
	params.LastReportAt = pgtype.Timestamptz{Time: failed, Valid: true}
	params.ManifestRecomputeFailedAt = params.LastReportAt
	params.ModelTargetErrorPaths = []string{}
	if err := mdmdb.New(h.ApplicationPool()).UpsertMDMDeclarationStatusIngest(ctx, params); err != nil {
		t.Fatal(err)
	}
	read()
	if got == nil || !got.Equal(failed) {
		t.Fatalf("new explicit failure lost: %v", got)
	}
}
