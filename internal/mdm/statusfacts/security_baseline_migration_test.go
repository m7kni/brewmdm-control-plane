package statusfacts_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The modern engine is qualified separately on the actual current canonical
// schema and ledger. Historical038 never receives later validation-target DDL.
func TestCurrentSchemaDeclarativeStatusProjectsCurrentVersionAndRejectsDowngrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	enrolment, report := uuid.New(), uuid.New()
	channel := "baseline-runtime-" + uuid.NewString()
	at := time.Now().UTC().Truncate(time.Microsecond)
	// A current-schema Mac target is independent of the retained typed v2 row.
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,model_identifier,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','VirtualMac2,1','macOS','27.0',gen_random_uuid())`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'test','magic','aa',1)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	rawReport := []byte(`{"StatusItems":{"device.operating-system.version":"27.0"},"Errors":[]}`)
	digest := sha256.Sum256(rawReport)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,received_at) VALUES($1,$2,$3,$4,$5)`, report, enrolment, rawReport, digest[:], at); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_applied_report_id,last_report_at) VALUES($1,$2,$2,$3)`, enrolment, report, at); err != nil {
		t.Fatal(err)
	}
	definitions, err := statusfacts.DefinitionsForVersion(2)
	if err != nil {
		t.Fatal(err)
	}
	legacy := statusfacts.DeviceFacts{SchemaVersion: 2, Items: []statusfacts.Item{}}
	for _, definition := range definitions {
		legacy.Items = append(legacy.Items, statusfacts.Item{StatusItem: definition.Name, Kind: definition.Kind, State: "unreported", Value: json.RawMessage("null")})
	}
	reportText := report.String()
	legacy.Items[0] = statusfacts.Item{StatusItem: definitions[0].Name, Kind: "string", State: "reported", ObservedAt: &at, ReportID: &reportText, Value: json.RawMessage(`"27.0"`)}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at) VALUES($1,2,$2,$3,$4)`, enrolment, raw, report, at); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(38), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	signer := sha256.Sum256(der)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, signer[:]); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, enrolment, "migration-test"); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "status", Data: []byte(`{"StatusItems":{"services.background-task":[]},"Errors":[],"FullReport":true}`), SignerCertificateDER: der}); err != nil {
		t.Fatal(err)
	}
	var version int
	var stored []byte
	var appliedReport uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT projection_version,device_facts,last_applied_report_id FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment).Scan(&version, &stored, &appliedReport); err != nil || version != statusfacts.CurrentSchemaVersion || appliedReport == report || appliedReport == uuid.Nil {
		t.Fatal("modern engine did not persist a new current-version report", err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	projected, err := statusfacts.ReadEnrolment(ctx, tx, enrolment)
	_ = tx.Rollback(ctx)
	if err != nil || projected.SchemaVersion != statusfacts.CurrentSchemaVersion || len(projected.Items) != len(statusfacts.Definitions()) {
		t.Fatal("modern engine current projection unreadable", err)
	}
	background := projected.Items[len(legacy.Items)]
	if background.StatusItem != "services.background-task" || background.State != "reported" || !bytes.Equal(background.Value, []byte(`[]`)) || background.ReportID == nil || *background.ReportID != appliedReport.String() || background.ObservedAt == nil {
		t.Fatal("modern engine current projection lost accepted report provenance")
	}
	var cursorReport uuid.UUID
	var cursorAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT last_applied_report_id,last_report_at FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, enrolment).Scan(&cursorReport, &cursorAt); err != nil || cursorReport != appliedReport || !background.ObservedAt.Equal(cursorAt) {
		t.Fatal("modern engine report cursor/projection provenance differ", err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_device_facts SET projection_version=2,device_facts=$2 WHERE enrolment_id=$1`, enrolment, raw); err == nil || !strings.Contains(err.Error(), "MDM_DEVICE_FACTS_VERSION_DOWNGRADE") {
		t.Fatal("current-version downgrade allowed", err)
	}
}

func TestSecurityBaselineMigration038Walks037RetainsV2AndChecksVersions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	// A numeric prefix is not an immutable catalogue: a later migration can
	// fill an earlier reserved ordinal. Reconstruct exact037 from 038's frozen
	// predecessor snapshot, then add only 038's own canonical fragment.
	const priorDigest = "724a384c84a5c40f7a97a4d78b015f710b8fbe675581a6028fb0092c047672d6"
	const targetDigest = "55737daae59eabd2b79a1da8ed09f91e8ece17aa26768655bddda05d923b592b"
	compressedPrior, err := os.ReadFile("../../../db/migrations/snapshots/" + priorDigest + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	priorReader, err := gzip.NewReader(bytes.NewReader(compressedPrior))
	if err != nil {
		t.Fatal(err)
	}
	priorSQL, err := io.ReadAll(priorReader)
	priorCloseErr := priorReader.Close()
	if err != nil || priorCloseErr != nil {
		t.Fatal("read exact037 snapshot", err, priorCloseErr)
	}
	files, priorFiles := fstest.MapFS{}, fstest.MapFS{}
	parts := strings.Split(string(priorSQL), "-- brewmdm-schema-fragment: ")
	if len(parts) < 2 || parts[0] != "" {
		t.Fatal("037 snapshot missing canonical fragment headers")
	}
	for _, part := range parts[1:] {
		name, body, ok := strings.Cut(part, "\n")
		if _, duplicate := priorFiles[name]; !ok || duplicate {
			t.Fatal("037 snapshot has malformed or duplicate fragment")
		}
		priorFiles[name] = &fstest.MapFile{Data: []byte(body)}
		files[name] = priorFiles[name]
	}
	const targetFragment = "000000001001_mdm_security_baseline_facts.sql"
	if _, exists := files[targetFragment]; exists {
		t.Fatal("038 fragment already in exact037 predecessor")
	}
	fragment, err := os.ReadFile("../../../db/schema/" + targetFragment)
	if err != nil {
		t.Fatal(err)
	}
	files[targetFragment] = &fstest.MapFile{Data: fragment}
	current, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	currentSteps := fstest.MapFS{}
	priorSteps := fstest.MapFS{}
	migrationPaths, err := filepath.Glob("../../../db/migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range migrationPaths {
		name := filepath.Base(path)
		if name[:3] > "038" {
			continue
		}
		// #nosec G304 -- path comes only from the fixed repository migration glob above, not external input.
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		currentSteps[name] = &fstest.MapFile{Data: data}
		if name[:3] < "038" {
			priorSteps[name] = &fstest.MapFile{Data: data}
		}
	}
	current, err = appschema.WithMigrations(current, currentSteps)
	if err != nil {
		t.Fatal(err)
	}
	var step appschema.Step
	for _, candidate := range current.Steps {
		if candidate.ID == "038" {
			step = candidate
		}
	}
	prior, err := appschema.Build(priorFiles)
	if err != nil || step.ID != "038" || prior.HexDigest() != priorDigest || current.HexDigest() != targetDigest || prior.HexDigest() != step.FromDigest || current.HexDigest() != step.ToDigest {
		t.Fatal("038 exact037 predecessor/target mismatch", err)
	}
	snapshot, err := os.ReadFile("../../../db/migrations/snapshots/" + step.FromDigest + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	expanded, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil || !bytes.Equal(expanded, prior.SQL) {
		t.Fatal("snapshot not exact037 source", err)
	}
	prior, err = appschema.WithMigrations(prior, priorSteps)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.Start(t)
	if err := appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
		t.Fatal(err)
	}
	enrolment, report := uuid.New(), uuid.New()
	channel := "baseline-migration-" + uuid.NewString()
	at := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version) VALUES($1,'macOS','27.0')`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'test','magic','aa',1)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	// Retained v2 fixture with real enrolment-owned report custody on post037.
	rawReport := []byte(`{"StatusItems":{"device.operating-system.version":"27.0"},"Errors":[]}`)
	digest := sha256.Sum256(rawReport)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,received_at) VALUES($1,$2,$3,$4,$5)`, report, enrolment, rawReport, digest[:], at); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_applied_report_id,last_report_at) VALUES($1,$2,$2,$3)`, enrolment, report, at); err != nil {
		t.Fatal(err)
	}
	definitions, err := statusfacts.DefinitionsForVersion(2)
	if err != nil {
		t.Fatal(err)
	}
	legacy := statusfacts.DeviceFacts{SchemaVersion: 2, Items: []statusfacts.Item{}}
	for _, definition := range definitions {
		legacy.Items = append(legacy.Items, statusfacts.Item{StatusItem: definition.Name, Kind: definition.Kind, State: "unreported", Value: json.RawMessage("null")})
	}
	reportText := report.String()
	legacy.Items[0] = statusfacts.Item{StatusItem: definitions[0].Name, Kind: "string", State: "reported", ObservedAt: &at, ReportID: &reportText, Value: json.RawMessage(`"27.0"`)}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at) VALUES($1,2,$2,$3,$4)`, enrolment, raw, report, at); err != nil {
		t.Fatal(err)
	}
	var before []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
		t.Fatal(err)
	}
	var stored []byte
	var version int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT projection_version,device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment).Scan(&version, &stored); err != nil || version != 2 || !bytes.Equal(before, stored) {
		t.Fatal("migration rewrote retainedv2", err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// This immutable038 database predates generation attribution. Qualify its
	// retained document normalization, not a modern current-generation DB read.
	var retained []byte
	err = tx.QueryRow(ctx, `SELECT device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment).Scan(&retained)
	_ = tx.Rollback(ctx)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := statusfacts.Decode(retained)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := statusfacts.Upgrade(decoded)
	if err != nil || normalized.SchemaVersion != statusfacts.CurrentSchemaVersion || len(normalized.Items) != len(statusfacts.Definitions()) {
		t.Fatal("retainedv2 unreadable", err)
	}
	oldItems, _ := json.Marshal(legacy.Items)
	newItems, _ := json.Marshal(normalized.Items[:len(legacy.Items)])
	if !bytes.Equal(oldItems, newItems) {
		t.Fatal("read changed v2 values/provenance")
	}
	last := normalized.Items[len(legacy.Items)]
	if last.StatusItem != "services.background-task" || last.State != "unreported" || last.ReportID != nil || last.ObservedAt != nil {
		t.Fatal("read invented v3 observation")
	}
	var walked string
	if err := h.MigrationPool().QueryRow(ctx, `SELECT to_digest FROM brewmdm_schema_migrations WHERE id='038'`).Scan(&walked); err != nil || walked != current.HexDigest() {
		t.Fatal("038 ledger missing", err)
	}
	expectConstraint := func(statement string, args ...any) {
		t.Helper()
		_, err := h.ApplicationPool().Exec(ctx, statement, args...)
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != "23514" {
			t.Fatalf("expected CHECK rejection, got %v", err)
		}
	}
	expectConstraint(`UPDATE mdm_enrolment_device_facts SET projection_version=4,device_facts=jsonb_set(device_facts,'{schemaVersion}','4') WHERE enrolment_id=$1`, enrolment)
	expectConstraint(`UPDATE mdm_enrolment_device_facts SET projection_version=3 WHERE enrolment_id=$1`, enrolment)
	// Exercise 038's DB version boundary with the real typed projector, without
	// asking a modern declarative engine to run against a historical schema.
	// The incremental report preserves the retained v2 values and provenance.
	nextReport := uuid.New()
	nextAt := at.Add(time.Second)
	nextRawReport := []byte(`{"StatusItems":{"services.background-task":[]},"Errors":[]}`)
	nextDigest := sha256.Sum256(nextRawReport)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,received_at) VALUES($1,$2,$3,$4,$5)`, nextReport, enrolment, nextRawReport, nextDigest[:], nextAt); err != nil {
		t.Fatal(err)
	}
	next, err := statusfacts.Apply(legacy, []statusfacts.ItemValue{{Name: "services.background-task", Value: json.RawMessage(`[]`)}}, false, nextReport, nextAt, macSubscription())
	if err != nil {
		t.Fatal(err)
	}
	preservedItems, err := json.Marshal(next.Items[:len(legacy.Items)])
	if err != nil || !bytes.Equal(oldItems, preservedItems) {
		t.Fatal("v3 projection changed retained v2 values/provenance", err)
	}
	background := next.Items[len(legacy.Items)]
	// Without a previous list baseline, an incremental list is partial even
	// when empty; only the separate current-schema FullReport establishes one.
	if next.SchemaVersion != statusfacts.CurrentSchemaVersion || background.StatusItem != "services.background-task" || background.State != "partial" || !bytes.Equal(background.Value, []byte(`[]`)) || background.ReportID == nil || *background.ReportID != nextReport.String() || background.ObservedAt == nil || !background.ObservedAt.Equal(nextAt) {
		t.Fatalf("v3 projection lost accepted report provenance: %+v", background)
	}
	// This database is exactly migration 038's schema, which admits typed
	// versions 1 to 3. Persist the version 3 view of the projection; the later
	// widening to version 4 has its own predecessor-walk proof.
	three, err := statusfacts.DefinitionsForVersion(3)
	if err != nil {
		t.Fatal(err)
	}
	threeNames := map[string]bool{}
	for _, definition := range three {
		threeNames[definition.Name] = true
	}
	retainedThree := statusfacts.DeviceFacts{SchemaVersion: 3}
	for _, item := range next.Items {
		if threeNames[item.StatusItem] {
			retainedThree.Items = append(retainedThree.Items, item)
		}
	}
	encodedNext, err := json.Marshal(retainedThree)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_device_facts SET projection_version=$2,device_facts=$3,last_applied_report_id=$4,updated_at=$5 WHERE enrolment_id=$1`, enrolment, retainedThree.SchemaVersion, encodedNext, nextReport, nextAt)
	if err != nil || updated.RowsAffected() != 1 {
		t.Fatal("application-role v3 projection update failed", err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT projection_version,device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment).Scan(&version, &stored); err != nil || version != 3 {
		t.Fatal("v3 projection not persisted on038", err)
	}
	persisted, err := statusfacts.Decode(stored)
	if err != nil {
		t.Fatal(err)
	}
	persistedJSON, err := json.Marshal(persisted)
	if err != nil || !bytes.Equal(encodedNext, persistedJSON) {
		t.Fatal("persisted v3 projection differs from accepted projector result", err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_device_facts SET projection_version=2,device_facts=$2 WHERE enrolment_id=$1`, enrolment, raw); err == nil || !strings.Contains(err.Error(), "MDM_DEVICE_FACTS_VERSION_DOWNGRADE") {
		t.Fatal("current-version downgrade allowed", err)
	}
	commandID := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo','x',clock_timestamp()+interval '1 hour')`, commandID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	insert := `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'SecurityInfo',$3,$4,clock_timestamp())`
	for _, bad := range []string{`{"schemaVersion":2,"state":"reported","settings":{}}`, `{"schemaVersion":1,"state":"reported","settings":{"FirewallEnabled":null}}`, `{"schemaVersion":1,"state":"reported","settings":{"FirewallEnabled":"true"}}`, `{"schemaVersion":1,"state":"reported","settings":{"LoggingOption":"unknown"}}`, `{"schemaVersion":1,"state":"reported","settings":{"Applications":[null]}}`, `{"schemaVersion":1,"state":"reported","settings":{"Applications":[{"Allowed":null}]}}`, `{"schemaVersion":1,"state":"invalid","settings":{}}`, `{"schemaVersion":1,"state":"reported","settings":{},"extension":1}`} {
		expectConstraint(insert, enrolment, commandID, statusfacts.FirewallInventoryPath, bad)
	}
	if _, err := h.ApplicationPool().Exec(ctx, insert, enrolment, commandID, statusfacts.FirewallInventoryPath, `{"schemaVersion":1,"state":"reported","settings":{"FirewallEnabled":false}}`); err != nil {
		t.Fatal("valid false rejected", err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, insert, enrolment, commandID, "SecurityInfo/SecurityInfo/FDE_Enabled", `true`); err != nil {
		t.Fatal("older generic inventory representation changed", err)
	}
}
