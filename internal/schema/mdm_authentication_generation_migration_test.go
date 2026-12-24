package schema_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

func TestAuthenticationGenerationMigration043RetainsLegacyReportsAndCustody(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "043" {
			index = i
			break
		}
	}
	if index < 0 {
		t.Fatal("immutable043 missing")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fixture := fpSeedCustodyAndBindings(ctx, t, h)
	report := uuid.New()
	body := `{"StatusItems":{},"Errors":[]}`
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest) VALUES($1,$2,$3,sha256(convert_to($3::jsonb::text,'UTF8')))`, report, fixture.DeviceEnrolmentID, body)
	exec(`INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_applied_report_id,last_report_at) VALUES($1,$2,$2,clock_timestamp())`, fixture.DeviceEnrolmentID, report)
	// The retained row is a version 3 document: this immutable 043 database
	// predates the version 4 widening, so it is built from the version 3 registry.
	definitions, definitionsErr := statusfacts.DefinitionsForVersion(3)
	if definitionsErr != nil {
		t.Fatal(definitionsErr)
	}
	retainedFacts := statusfacts.DeviceFacts{SchemaVersion: 3}
	for _, definition := range definitions {
		retainedFacts.Items = append(retainedFacts.Items, statusfacts.Item{StatusItem: definition.Name, Kind: definition.Kind, State: "unreported", Value: json.RawMessage("null")})
	}
	doc, _ := json.Marshal(retainedFacts)
	exec(`INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at) VALUES($1,3,$2,$3,clock_timestamp())`, fixture.DeviceEnrolmentID, doc, report)
	retained := func() []byte {
		t.Helper()
		var raw []byte
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT jsonb_build_object('report',(SELECT to_jsonb(r)-'authentication_generation' FROM mdm_declaration_status_reports r WHERE id=$1),'ingest',(SELECT to_jsonb(i)-'authentication_generation' FROM mdm_declaration_status_ingest i WHERE enrolment_id=$2),'typed',(SELECT to_jsonb(f)-'authentication_generation' FROM mdm_enrolment_device_facts f WHERE enrolment_id=$2))`, report, fixture.DeviceEnrolmentID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := retained()
	fpApply(ctx, t, h, target)
	fpAssertCustodyAndBindings(ctx, t, h, fixture)
	if !bytes.Equal(before, retained()) {
		t.Fatal("migration altered legacy reports, cursor or typed document")
	}
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migration043 catalogue differs from fresh exact043 target")
	}
	var attributed bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_devices WHERE device_channel_id=$1 AND authentication_generation IS NOT NULL) OR EXISTS(SELECT 1 FROM mdm_declaration_status_reports WHERE id=$2 AND authentication_generation IS NOT NULL) OR EXISTS(SELECT 1 FROM mdm_declaration_status_ingest WHERE enrolment_id=$3 AND authentication_generation IS NOT NULL) OR EXISTS(SELECT 1 FROM mdm_enrolment_device_facts WHERE enrolment_id=$3 AND authentication_generation IS NOT NULL)`, fixture.DeviceChannel, report, fixture.DeviceEnrolmentID).Scan(&attributed); err != nil || attributed {
		t.Fatalf("migration backfilled unproven generation=%v err=%v", attributed, err)
	}
	var ledger int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id='043' AND from_digest=$1 AND to_digest=$2`, prior.HexDigest(), target.HexDigest()).Scan(&ledger); err != nil || ledger != 1 {
		t.Fatalf("exact043 ledger=%d err=%v", ledger, err)
	}
	_, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest) VALUES($1,$2,$3,sha256(convert_to($3::jsonb::text,'UTF8')))`, uuid.New(), fixture.DeviceEnrolmentID, body)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("NULL legacy duplicate bypassed uniqueness: %v", err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	facts, observed, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, fixture.DeviceEnrolmentID)
	_ = tx.Rollback(ctx)
	if err != nil || observed {
		t.Fatalf("legacy availability=%v err=%v", observed, err)
	}
	for _, item := range facts.Items {
		if item.State != "unreported" {
			t.Fatal("legacy row manufactured current evidence")
		}
	}
	generation := uuid.New()
	exec(`UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, fixture.DeviceChannel, generation)
	exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES($1,$2,$3,sha256(convert_to($3::jsonb::text,'UTF8')),$4)`, uuid.New(), fixture.DeviceEnrolmentID, body, generation)
	if !bytes.Equal(before, retained()) {
		t.Fatal("new generation changed retained legacy history")
	}
}
