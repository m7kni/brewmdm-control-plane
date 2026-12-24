package adesync

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Select the immutable039 snapshot and only040's own fragment, not a numeric
// prefix that can absorb later reserved ordinals or the latest schema.
func migration040Sources(t *testing.T) (appschema.Source, appschema.Source, fstest.MapFS) {
	t.Helper()
	const priorDigest = "ade1f48b77c8e040cad01c6caa344627e6852bf822ea9965aae30dcc9256be84"
	const targetDigest = "8b956323587b9e32d3377cec7b70fc6ff1558470e383ed0c44a723487647b3eb"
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
		t.Fatal("read exact039 snapshot", err, priorCloseErr)
	}
	priorFiles, currentFiles := fstest.MapFS{}, fstest.MapFS{}
	parts := strings.Split(string(priorSQL), "-- brewmdm-schema-fragment: ")
	if len(parts) < 2 || parts[0] != "" {
		t.Fatal("039 snapshot missing canonical fragment headers")
	}
	for _, part := range parts[1:] {
		name, body, ok := strings.Cut(part, "\n")
		if _, duplicate := priorFiles[name]; !ok || duplicate {
			t.Fatal("039 snapshot has malformed or duplicate fragment")
		}
		priorFiles[name] = &fstest.MapFile{Data: []byte(body)}
		currentFiles[name] = priorFiles[name]
	}
	const targetFragment = "000000001003_ade_device_sync.sql"
	if _, exists := currentFiles[targetFragment]; exists {
		t.Fatal("040 fragment already in exact039 predecessor")
	}
	fragment, err := os.ReadFile("../../../db/schema/" + targetFragment)
	if err != nil {
		t.Fatal(err)
	}
	currentFiles[targetFragment] = &fstest.MapFile{Data: fragment}
	prior, err := appschema.Build(priorFiles)
	if err != nil {
		t.Fatal(err)
	}
	current, err := appschema.Build(currentFiles)
	if err != nil {
		t.Fatal(err)
	}
	allSteps, priorSteps := fstest.MapFS{}, fstest.MapFS{}
	steps, err := filepath.Glob("../../../db/migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range steps {
		name := filepath.Base(path)
		if name[:3] > "040" {
			continue
		}
		raw, err := os.ReadFile(path) // #nosec G304 -- fixed repository migration glob, never operator input.
		if err != nil {
			t.Fatal(err)
		}
		allSteps[name] = &fstest.MapFile{Data: raw}
		if name[:3] < "040" {
			priorSteps[name] = &fstest.MapFile{Data: raw}
		}
	}
	prior, err = appschema.WithMigrations(prior, priorSteps)
	if err != nil {
		t.Fatal(err)
	}
	current, err = appschema.WithMigrations(current, allSteps)
	if err != nil {
		t.Fatal(err)
	}
	step := current.Steps[len(current.Steps)-1]
	if step.ID != "040" || step.FromDigest != prior.HexDigest() || step.ToDigest != current.HexDigest() || prior.HexDigest() != priorDigest || current.HexDigest() != targetDigest {
		t.Fatal("040 is not bound to exact landed039 canonical shape")
	}
	compressed, err := fs.ReadFile(os.DirFS("../../../db/migrations/snapshots"), step.FromDigest+".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	expanded, err := io.ReadAll(reader)
	closeErr := reader.Close()
	if err != nil || closeErr != nil || !bytes.Equal(expanded, prior.SQL) {
		t.Fatal("040 predecessor snapshot not exact canonical039 executable bytes")
	}
	return prior, current, allSteps
}
func retained039(ctx context.Context, t *testing.T, pool *pgxpool.Pool) []byte {
	t.Helper()
	var document []byte
	err := pool.QueryRow(ctx, `SELECT jsonb_build_object('credentials',(SELECT jsonb_agg(to_jsonb(c) ORDER BY credential_kind) FROM mdm_instance_credentials c),'custody',(SELECT jsonb_agg(to_jsonb(t) ORDER BY custody_id) FROM mdm_ade_token_custody t),'envelopes',(SELECT jsonb_agg(to_jsonb(e) ORDER BY instance_id) FROM instance_dek_envelopes e),'enrolments',(SELECT jsonb_agg(to_jsonb(m) ORDER BY id) FROM mdm_enrolments m),'identities',(SELECT jsonb_agg(to_jsonb(i) ORDER BY certificate_sha256) FROM mdm_certificate_auth_associations i))`).Scan(&document)
	if err != nil {
		t.Fatal("retained fixture projection unavailable")
	}
	return document
}
func seedMigrationCustody(ctx context.Context, t *testing.T, h *testdb.Harness) *ade.PostgresTokenCustody {
	t.Helper()
	wrapping := sha256.Sum256([]byte("constructed migration040 wrapping key"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	var instance string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	custody, err := ade.NewPostgresTokenCustody(h.ApplicationPool(), manager)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ade.ClientConfig{UserAgent: "BrewMDM migration040 constructed source", Transport: transport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "mdmenrollment.apple.com" || r.Header.Get("X-Server-Protocol-Version") != "10" || r.Header.Get("User-Agent") == "" {
			t.Fatal("migration fixture request contract")
		}
		if r.URL.Path == "/session" {
			return reply(200, `{"auth_session_token":"constructed-session"}`), nil
		}
		if r.URL.Path != "/account" {
			t.Fatal("unexpected migration provider request")
		}
		return reply(200, `{"server_uuid":"migration-server","server_name":"constructed server","admin_id":"constructed hint"}`), nil
	})}
	raw := []byte(`{"consumer_key":"constructed-consumer","consumer_secret":"constructed-secret","access_token":"constructed-access","access_secret":"constructed-access-secret","access_token_expiry":"2031-01-01T00:00:00.123456789Z"}`)
	defer clear(raw)
	if err = custody.Import(ctx, raw, "", cfg); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_instance_credentials SET ade_cursor='constructed-retained-cursor',ade_cursor_observed_at=$1 WHERE credential_kind='ade-token'`, fixtureNow); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,operating_system,os_version) VALUES('retained-device','retained-serial','macOS','27.0')`); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,'retained-device','retained-device','device',true,'constructed-topic','constructed-magic','aa',1)`, uuid.New()); err != nil {
		t.Fatal(err)
	}
	cert := sha256.Sum256([]byte("constructed retained certificate identity"))
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('retained-device',$1)`, cert[:]); err != nil {
		t.Fatal(err)
	}
	return custody
}
func assert039Unchanged(ctx context.Context, t *testing.T, h *testdb.Harness, prior appschema.Source, before []byte) {
	t.Helper()
	after := retained039(ctx, t, h.ApplicationPool())
	defer clear(after)
	if !bytes.Equal(before, after) {
		t.Fatal("039 custody/credentials/envelope/enrollment identity mutated")
	}
	var digest string
	var count int
	var exists bool
	if err := h.MigrationPool().QueryRow(ctx, `SELECT digest FROM brewmdm_schema_state WHERE singleton`).Scan(&digest); err != nil || digest != prior.HexDigest() {
		t.Fatal("failed040 advanced schema state")
	}
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations`).Scan(&count); err != nil || count != 39 {
		t.Fatal("failed040 advanced migration ledger")
	}
	if err := h.MigrationPool().QueryRow(ctx, `SELECT to_regclass('public.mdm_ade_sync_state') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatal("failed040 left partial schema")
	}
}
func syncCatalog(ctx context.Context, t *testing.T, pool *pgxpool.Pool) []byte {
	t.Helper()
	var raw []byte
	if err := pool.QueryRow(ctx, `SELECT jsonb_build_object('columns',(SELECT jsonb_agg(to_jsonb(c) ORDER BY table_name,ordinal_position) FROM (SELECT table_name,column_name,ordinal_position,data_type,udt_name,is_nullable,column_default,character_maximum_length FROM information_schema.columns WHERE table_schema='public' AND table_name IN ('mdm_ade_sync_state','mdm_ade_device_operations','mdm_ade_devices','mdm_ade_profiles','mdm_ade_profile_assignments')) c),'constraints',(SELECT jsonb_agg(to_jsonb(c) ORDER BY relation,name) FROM (SELECT conrelid::regclass::text AS relation,conname AS name,pg_get_constraintdef(oid) AS definition FROM pg_constraint WHERE connamespace='public'::regnamespace AND conrelid IN ('mdm_ade_sync_state'::regclass,'mdm_ade_device_operations'::regclass,'mdm_ade_devices'::regclass,'mdm_ade_profiles'::regclass,'mdm_ade_profile_assignments'::regclass)) c),'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY table_name,grantee,privilege_type) FROM (SELECT table_name,grantee,privilege_type FROM information_schema.role_table_grants WHERE table_schema='public' AND table_name IN ('mdm_ade_sync_state','mdm_ade_device_operations','mdm_ade_devices','mdm_ade_profiles','mdm_ade_profile_assignments')) g))`).Scan(&raw); err != nil {
		t.Fatal("canonical sync catalog projection unavailable")
	}
	return raw
}
func TestMigration040Canonical039RetentionRollbackAndFreshShape(t *testing.T) {
	t.Parallel()
	prior, current, steps := migration040Sources(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := testdb.StartEmpty(t)
	if err := appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
		t.Fatal(err)
	}
	custody := seedMigrationCustody(ctx, t, h)
	coordinates, err := custody.Coordinates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before := retained039(ctx, t, h.ApplicationPool())
	defer clear(before)
	// Fault AFTER all of040's real DDL proves the entire batch rolls back, not
	// merely that malformed input is refused before touching anything.
	for _, fault := range []string{"SELECT 1/0;", "SELECT pg_sleep(5);"} {
		faultSteps := fstest.MapFS{}
		for name, file := range steps {
			faultSteps[name] = &fstest.MapFile{Data: append([]byte(nil), file.Data...)}
		}
		faultSteps["040_ade_device_sync.sql"].Data = append(faultSteps["040_ade_device_sync.sql"].Data, []byte("\n"+fault+"\n")...)
		broken, err := appschema.WithMigrations(current, faultSteps)
		if err != nil {
			t.Fatal(err)
		}
		attemptCtx := ctx
		attemptCancel := func() {}
		if strings.Contains(fault, "pg_sleep") {
			attemptCtx, attemptCancel = context.WithTimeout(ctx, 250*time.Millisecond)
		}
		err = appschema.Apply(attemptCtx, h.MigrationPool(), broken)
		if strings.Contains(fault, "pg_sleep") && !errors.Is(attemptCtx.Err(), context.DeadlineExceeded) {
			t.Fatal("cancellation control failed before its caller deadline")
		}
		attemptCancel()
		if err == nil {
			t.Fatal("late040 failure/cancellation did not refuse apply")
		}
		assert039Unchanged(ctx, t, h, prior, before)
	}
	if err = appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
		t.Fatal(err)
	}
	after := retained039(ctx, t, h.ApplicationPool())
	defer clear(after)
	if !bytes.Equal(before, after) {
		t.Fatal("successful040 rewrote retained039 custody/enrollments")
	}
	loaded, err := custody.Load(ctx, coordinates)
	if err != nil {
		t.Fatal("retained authenticated token unreadable after040")
	}
	loaded.Clear()
	var digest string
	var count int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT digest FROM brewmdm_schema_state WHERE singleton`).Scan(&digest); err != nil || digest != current.HexDigest() {
		t.Fatal("040 target digest not committed")
	}
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations`).Scan(&count); err != nil || count != 40 {
		t.Fatal("040 ledger not committed")
	}
	migrated := syncCatalog(ctx, t, h.MigrationPool())
	for _, table := range []string{"mdm_ade_sync_state", "mdm_ade_device_operations", "mdm_ade_devices", "mdm_ade_profiles", "mdm_ade_profile_assignments"} {
		for _, pool := range []*pgxpool.Pool{h.DeliveryPool(), h.AssetPool()} {
			if _, err = pool.Exec(ctx, "SELECT * FROM "+table); err == nil {
				t.Fatal("non-app role read ADE observations")
			}
		}
	}
	if _, err = h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_ade_device_operations`); err == nil {
		t.Fatal("app role deleted ADE operation history")
	}
	if _, err = h.ApplicationPool().Exec(ctx, `DROP TABLE mdm_ade_sync_state`); err == nil {
		t.Fatal("app role acquired DDL authority")
	}
	// Finish the immutable040 proof before invoking any current reader.
	// Reset only this disposable harness and compare the exact fresh040 target.
	h.Reset(t)
	if err = appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
		t.Fatal(err)
	}
	fresh := syncCatalog(ctx, t, h.MigrationPool())
	if !bytes.Equal(migrated, fresh) {
		t.Fatal("migrated040 physical shape/grants differ from canonical fresh040")
	}
	// The current store requires later ledger steps. Seed legitimate custody on
	// this fresh040 database, then walk the REAL forward chain, not a fragment
	// prefix or a rewritten historical predecessor.
	custody = seedMigrationCustody(ctx, t, h)
	coordinates, err = custody.Coordinates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	latest, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	if err = appschema.Apply(ctx, h.MigrationPool(), latest); err != nil {
		t.Fatal(err)
	}
	t.Log("immutable039/040 custody, rollback/cancel, grants and fresh shape proved before current forward chain")
	store, err := NewPostgresStore(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.BeginSync(ctx, Binding{ServerID: "migration-server", CredentialVersion: coordinates.Version})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close(ctx)
	if tx.Cursor() != (Cursor{}) {
		t.Fatal("fresh current sync unexpectedly resumed a checkpoint")
	}
	if err = tx.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if err = tx.Apply(ctx, []ade.Device{{SerialNumber: "new-observation"}}, fixtureNow); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx, Cursor{Value: "new-checkpoint", ObservedAt: fixtureNow}); err != nil {
		t.Fatal(err)
	}
	tx.Close(ctx)
	var fullFetch bool
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT r.full_fetch AND r.baseline_receipt_id=r.receipt_id FROM mdm_ade_sync_state s JOIN mdm_ade_sync_receipts r ON r.receipt_id=s.bridge_receipt_id WHERE s.server_id='migration-server' AND s.cursor_value='new-checkpoint'`).Scan(&fullFetch); err != nil || !fullFetch {
		t.Fatalf("current full-fetch receipt was not committed by Reset/Apply/Commit: %v", err)
	}
}
