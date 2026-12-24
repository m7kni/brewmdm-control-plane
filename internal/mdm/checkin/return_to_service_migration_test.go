package checkin

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Immutable044 selects its exact043 predecessor, not latest migrations or a
// numeric glob that later reservations can change. Full schema fingerprints
// remain in the unchanged internal/schema suite; this adds consumer custody.
func rtsMigrationSources(t *testing.T) (appschema.Source, appschema.Source) {
	t.Helper()
	const from = "295269f456531bf821d7c5cfdd245ff37f69a25024e4d215c292d39f231146d8"
	compressed, err := os.ReadFile("../../../db/migrations/snapshots/" + from + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	prior, err := io.ReadAll(reader)
	closeErr := reader.Close()
	if err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	source := appschema.Source{SQL: prior, Digest: sha256.Sum256(prior)}
	if source.HexDigest() != from {
		t.Fatal("044 predecessor digest changed")
	}
	fragment, err := os.ReadFile("../../../db/schema/000000001007_mdm_return_to_service.sql")
	if err != nil {
		t.Fatal(err)
	}
	nextSQL := append(append([]byte(nil), prior...), []byte("-- brewmdm-schema-fragment: 000000001007_mdm_return_to_service.sql\n")...)
	nextSQL = append(nextSQL, fragment...)
	current := appschema.Source{SQL: nextSQL, Digest: sha256.Sum256(nextSQL)}
	step, err := os.ReadFile("../../../db/migrations/044_mdm_return_to_service.sql")
	if err != nil {
		t.Fatal(err)
	}
	steps, priorSteps := fstest.MapFS{}, fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/migrations"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if name[:3] > "044" {
			continue
		}
		raw, err := fs.ReadFile(os.DirFS("../../../db/migrations"), name)
		if err != nil {
			t.Fatal(err)
		}
		steps[name] = &fstest.MapFile{Data: raw}
		if name[:3] < "044" {
			priorSteps[name] = steps[name]
		}
	}
	source, err = appschema.WithMigrations(source, priorSteps)
	if err != nil {
		t.Fatal(err)
	}
	steps["044_mdm_return_to_service.sql"] = &fstest.MapFile{Data: step}
	current, err = appschema.WithMigrations(current, steps)
	if err != nil {
		t.Fatal(err)
	}
	last := current.Steps[len(current.Steps)-1]
	if len(current.Steps) != 44 || last.ID != "044" || last.FromDigest != from || last.ToDigest != current.HexDigest() {
		t.Fatal("044 not exact predecessor/own fragment delta")
	}
	if !bytes.Equal(last.SQL, fragment) {
		t.Fatal("044 DDL differs from canonical1007")
	}
	bound := "make_interval(secs => " + strconv.FormatInt(returnToServiceLimits.MaximumPlanLifetimeSeconds, 10) + ")"
	if !strings.Contains(string(fragment), bound) {
		t.Fatal("schema max-plan duration diverged from sole limits JSON")
	}
	return source, current
}
func retainedRTSMigration(t *testing.T, h *testdb.Harness) []byte {
	t.Helper()
	var b []byte
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT jsonb_build_object('enrolments',(SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM mdm_enrolments e),'devices',(SELECT jsonb_agg(to_jsonb(d) ORDER BY device_channel_id) FROM mdm_devices d),'associations',(SELECT jsonb_agg(to_jsonb(a) ORDER BY certificate_sha256) FROM mdm_certificate_auth_associations a),'escrow',(SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM mdm_device_escrow e),'ADE',(SELECT jsonb_agg(to_jsonb(a) ORDER BY server_id,serial_number) FROM mdm_ade_devices a),'queue',(SELECT jsonb_agg(to_jsonb(q) ORDER BY id) FROM mdm_enrolment_queue q),'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM audit_events a))`).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}
func rtsCatalog(t *testing.T, h *testdb.Harness) []byte {
	t.Helper()
	var out bytes.Buffer
	for _, query := range []string{
		`SELECT jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull,coalesce(pg_get_expr(d.adbin,d.adrelid),''))::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum WHERE n.nspname='public' AND a.attnum>0 AND NOT a.attisdropped ORDER BY 1`,
		`SELECT jsonb_build_array(c.relname,con.conname,pg_get_constraintdef(con.oid),con.convalidated)::text FROM pg_constraint con JOIN pg_class c ON c.oid=con.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' ORDER BY 1`,
		`SELECT jsonb_build_array(c.relname,pg_get_indexdef(i.indexrelid))::text FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' ORDER BY 1`,
		`SELECT jsonb_build_array(p.proname,pg_get_function_identity_arguments(p.oid),pg_get_functiondef(p.oid),p.proacl)::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' ORDER BY 1`,
		`SELECT jsonb_build_array(c.relname,t.tgname,pg_get_triggerdef(t.oid),t.tgenabled)::text FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND NOT t.tgisinternal ORDER BY 1`,
		`SELECT jsonb_build_array(table_name,grantee,privilege_type)::text FROM information_schema.table_privileges WHERE table_schema='public' ORDER BY 1`,
		`SELECT jsonb_build_array(table_name,column_name,grantee,privilege_type)::text FROM information_schema.column_privileges WHERE table_schema='public' ORDER BY 1`,
	} {
		rows, err := h.MigrationPool().Query(t.Context(), query)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			if err = rows.Scan(&s); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			out.WriteString(s)
			out.WriteByte('\n')
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	return out.Bytes()
}
func TestReturnToServiceMigration044CustodyAndPermissions(t *testing.T) {
	t.Parallel()
	prior, current := rtsMigrationSources(t)
	h := testdb.StartEmpty(t)
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	if err := appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
		t.Fatal(err)
	}
	fresh := rtsCatalog(t, h)
	h.Reset(t)
	if err := appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
		t.Fatal(err)
	}
	id, command := uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte("synthetic retained certificate"))
	steps := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,serial_number) VALUES('migration-043','synthetic-serial')`, nil},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,'migration-043','migration-043','device')`, []any{id}},
		{`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('migration-043',$1)`, []any{digest[:]}},
		{`INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,'migration-043','bootstrap',1,1,decode(repeat('01',12),'hex'),decode('0102','hex'),decode(repeat('02',16),'hex'))`, []any{uuid.New()}},
		{`INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES('synthetic-server','synthetic-version'); INSERT INTO mdm_ade_devices VALUES('synthetic-server','synthetic-serial','{}',1,0,false)`, nil},
		{`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,'synthetic-command','DeviceInformation',decode('01','hex'),clock_timestamp()+interval '1 hour')`, []any{command}},
		{`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'queued')`, []any{uuid.New(), id, command}},
		{`INSERT INTO audit_events(event_type,occurred_at) VALUES('foundation.started',clock_timestamp())`, nil},
	}
	for _, step := range steps {
		if _, err := h.ApplicationPool().Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	retained := retainedRTSMigration(t, h)
	priorCatalog := rtsCatalog(t, h)
	// Deliberate SQL fault after all044 DDL observes atomic migration rollback,
	// not a parser/compile/startup failure. This mutant is never a gate input.
	failing := current
	failing.Steps = append([]appschema.Step(nil), current.Steps...)
	last := &failing.Steps[len(failing.Steps)-1]
	last.SQL = append(append([]byte(nil), last.SQL...), []byte("SELECT 1/0;\n")...)
	last.Digest = sha256.Sum256(append([]byte(fmt.Sprintf("-- brewmdm-migration: %s\n-- from-digest: %s\n-- to-digest: %s\n", last.ID, last.FromDigest, last.ToDigest)), last.SQL...))
	if err := appschema.Apply(ctx, h.MigrationPool(), failing); err == nil || !strings.Contains(err.Error(), "division by zero") {
		t.Fatalf("migration fault not observed at intended SQL: %v", err)
	}
	if !bytes.Equal(priorCatalog, rtsCatalog(t, h)) || !bytes.Equal(retained, retainedRTSMigration(t, h)) {
		t.Fatal("failed044 left DDL/custody effects")
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fresh, rtsCatalog(t, h)) {
		t.Fatal("fresh vs upgraded044 catalog/permissions differ")
	}
	if !bytes.Equal(retained, retainedRTSMigration(t, h)) {
		t.Fatal("044 lost/rewrote retained channel,escrow,queue,ADE,audit")
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id='044'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("044 ledger count=%d err=%v", count, err)
	}
	// All forbidden operations are actual SQL as brewmdm_app, not privilege-name
	// assertions. Approval insertion is fixture data, not authoring authorization.
	actor, plan := uuid.New(), uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_return_to_service_plans(id,enrolment_id,device_channel_id,approved_certificate_sha256,approved_by,approved_session_id,approved_at,expires_at) VALUES($1,$2,'migration-043',$3,$4,$5,clock_timestamp(),clock_timestamp()+interval '1 hour')`, plan, id, digest[:], actor, uuid.New()); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{`UPDATE mdm_return_to_service_plans SET approved_by=approved_by`, `UPDATE mdm_return_to_service_plans SET approved_certificate_sha256=approved_certificate_sha256`, `UPDATE mdm_return_to_service_plans SET expires_at=expires_at`, `UPDATE mdm_return_to_service_plans SET preserve_data_plan=true`, `DELETE FROM mdm_return_to_service_plans`, `UPDATE mdm_enrolments SET ade=true`} {
		if _, err := h.ApplicationPool().Exec(ctx, sql); err == nil {
			t.Fatalf("forbidden app operation succeeded: %s", sql)
		}
	}
	for _, sql := range []string{`UPDATE mdm_return_to_service_plans SET state='consumed'`, `UPDATE mdm_return_to_service_plans SET state='voided'`, `UPDATE mdm_return_to_service_plans SET state='approved',terminal_at=clock_timestamp()`} {
		if _, err := h.ApplicationPool().Exec(ctx, sql); err == nil {
			t.Fatalf("incoherent state admitted: %s", sql)
		}
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `UPDATE mdm_return_to_service_plans SET state='consumed',terminal_at=clock_timestamp(),consumed_body_sha256=$2 WHERE id=$1`, plan, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE mdm_return_to_service_plans SET state='approved',terminal_at=NULL,consumed_body_sha256=NULL WHERE id=$1`, plan); err == nil {
		t.Fatal("terminal approval revived through narrow app grants")
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("immutable043 snapshot→044 preserves custody/queue/ADE/audit; fresh/upgraded catalog equal; idempotent ledger, terminal immutability and least-privilege negative SQL")
}
