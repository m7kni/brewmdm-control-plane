package layercompose

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestLayerMigration028PreservesExistingDatabaseAndGuardsRejectionUpdates(t *testing.T) {
	t.Parallel()
	h := testdb.StartEmpty(t)
	ctx := context.Background()
	snapshot, err := os.ReadFile("../../../db/migrations/snapshots/f4529d4296d309c5d1dcf39089c103d171d8b9f8373c37e946cd0402d75ca427.sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	prior, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	priorDigest := sha256.Sum256(prior)
	if expected := "f4529d4296d309c5d1dcf39089c103d171d8b9f8373c37e946cd0402d75ca427"; (appschema.Source{SQL: prior, Digest: priorDigest}).HexDigest() != expected {
		t.Fatal("snapshot is not the exact deployed predecessor")
	}
	oldSource := appschema.Source{SQL: prior, Digest: priorDigest}
	migrationRoot := os.DirFS("../../../db/migrations")
	// Historical proofs consume exact contiguous IDs, never the latest ledger.
	migrationPrefix := func(lastID int) fstest.MapFS {
		t.Helper()
		files := fstest.MapFS{}
		for id := 1; id <= lastID; id++ {
			names, err := fs.Glob(migrationRoot, fmt.Sprintf("%03d_*.sql", id))
			if err != nil {
				t.Fatal(err)
			}
			if len(names) != 1 {
				t.Fatalf("migration %03d: want one canonical step, got %v", id, names)
			}
			raw, err := fs.ReadFile(migrationRoot, names[0])
			if err != nil {
				t.Fatal(err)
			}
			files[names[0]] = &fstest.MapFile{Data: raw}
		}
		return files
	}
	oldSource, err = appschema.WithMigrations(oldSource, migrationPrefix(27))
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), oldSource); err != nil {
		t.Fatal(err)
	}
	// This immutable historical shape predates the platform discriminator.
	enrolment, channel := uuid.New(), "migration-028-"+uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'SERIAL','Mac1','macOS','14.0')`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','com.apple.mgmt.test','magic','aa',true,1)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	// Migration 029 retains the exact 028 shape as its prior-shape snapshot.
	finalSnapshot, err := fs.ReadFile(migrationRoot, "snapshots/bdfb7298d792385e4038a2bcd7130ef798dff1c9f9661854f3d7c465de5a38af.sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	finalReader, err := gzip.NewReader(bytes.NewReader(finalSnapshot))
	if err != nil {
		t.Fatal(err)
	}
	finalSQL, err := io.ReadAll(finalReader)
	if err != nil {
		t.Fatal(err)
	}
	if err := finalReader.Close(); err != nil {
		t.Fatal(err)
	}
	future := appschema.Source{SQL: finalSQL, Digest: sha256.Sum256(finalSQL)}
	if future.HexDigest() != "bdfb7298d792385e4038a2bcd7130ef798dff1c9f9661854f3d7c465de5a38af" {
		t.Fatalf("future digest drifted: %s", future.HexDigest())
	}
	future, err = appschema.WithMigrations(future, migrationPrefix(28))
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), future); err != nil {
		t.Fatal(err)
	}
	var previous, final string
	if err := h.MigrationPool().QueryRow(ctx, `SELECT from_digest,to_digest FROM brewmdm_schema_migrations WHERE id='028'`).Scan(&previous, &final); err != nil {
		t.Fatal(err)
	}
	if previous != "f4529d4296d309c5d1dcf39089c103d171d8b9f8373c37e946cd0402d75ca427" || final != future.HexDigest() {
		t.Fatalf("migration chain %s -> %s, want prior -> %s", previous, final, future.HexDigest())
	}
	var retained bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1)`, enrolment).Scan(&retained); err != nil {
		t.Fatal(err)
	}
	if !retained {
		t.Fatal("migration rebuilt the existing enrolment database")
	}
	var allowed, forbidden, deleteAllowed bool
	if err := h.MigrationPool().QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','mdm_layer_evaluations','unit_rejections','UPDATE'),has_column_privilege('brewmdm_app','mdm_layer_evaluations','status','UPDATE'),has_table_privilege('brewmdm_app','mdm_layer_evaluations','DELETE')`).Scan(&allowed, &forbidden, &deleteAllowed); err != nil {
		t.Fatal(err)
	}
	if !allowed || forbidden || deleteAllowed {
		t.Fatalf("migration privilege grant broadened: rejection=%t status=%t delete=%t", allowed, forbidden, deleteAllowed)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	evaluation := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,retained_generation,claim_inputs,causing_revisions,trigger_kinds,evaluated_at) VALUES($1,$2,1,'unchanged','none','v1',0,'[]','[]','{}',clock_timestamp())`, evaluation, enrolment); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_layer_evaluations SET unit_rejections='[]' WHERE id=$1`, evaluation); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("fresh migration-era evaluation refused own transaction: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_layer_evaluations SET unit_rejections='[]' WHERE id=$1`, evaluation); err == nil {
		t.Fatal("migrated schema allowed retroactive rejection-evidence rewrite")
	}
}
