package schema_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

func receiptMigrationSources(t *testing.T) (appschema.Source, appschema.Source) {
	t.Helper()
	files := fstest.MapFS{}
	paths, err := filepath.Glob("../../db/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path) // #nosec G304 -- fixed repository-owned schema glob, not caller input.
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Base(path)] = &fstest.MapFile{Data: raw}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	target, err := appschema.WithMigrations(source, os.DirFS("../../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range target.Steps {
		if step.ID == "116" {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("receipt migration116 missing")
	}
	if index+1 < len(target.Steps) {
		target = fpSnapshotSource(t, target, index+1)
	}
	last := target.Steps[index]
	const predecessor = "96b8dbe6fb253bd71469bcd08f5543d8f2699973daecfa7a7ddda6554f496fd1"
	if last.ID != "116" || last.FromDigest != predecessor || target.Steps[index-1].ID != "115" {
		t.Fatal("receipt migration did not extend exact115")
	}
	compressed, err := os.ReadFile("../../db/migrations/snapshots/" + predecessor + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	zip, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	priorSQL, err := io.ReadAll(zip)
	if err != nil {
		t.Fatal(err)
	}
	if err = zip.Close(); err != nil {
		t.Fatal(err)
	}
	prior := appschema.Source{SQL: priorSQL, Digest: sha256.Sum256(priorSQL), Steps: target.Steps[:len(target.Steps)-1]}
	if prior.HexDigest() != predecessor {
		t.Fatal("snapshot is not actual115")
	}
	return prior, target
}

func TestReceiptMaintenance116Preserves115AndRequiresPreprovisionedRole(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	prior, target := receiptMigrationSources(t)
	h := testdb.Start(t)
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	if _, err := h.AdminPool().Exec(ctx, `INSERT INTO users(id,role) VALUES('11111111-1111-4111-8111-111111111111','owner');
 INSERT INTO mdm_update_latest_resolve_receipts VALUES(sha256('retained-receipt'::bytea),'11111111-1111-4111-8111-111111111111',sha256('body'::bytea),'{}'::bytea,clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	// Remove the LOGIN entirely, not just its name. The harness provisions it
	// only for the happy path, exactly as an environment must; no harness hook
	// runs during migration application or may recreate it behind this proof.
	password := h.ReceiptMaintenancePool().Config().ConnConfig.Password
	h.ReceiptMaintenancePool().Close()
	var quotedPassword string
	if err := h.AdminPool().QueryRow(ctx, `SELECT quote_literal($1)`, password).Scan(&quotedPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `REVOKE ALL ON SCHEMA public FROM brewmdm_receipt_maintenance; REVOKE ALL ON DATABASE brewmdm_test FROM brewmdm_receipt_maintenance; DROP ROLE brewmdm_receipt_maintenance`); err != nil {
		t.Fatal(err)
	}
	restore := func() {
		t.Helper()
		cleanup, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if _, err := h.AdminPool().Exec(cleanup, `CREATE ROLE brewmdm_receipt_maintenance LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD `+quotedPassword+`; GRANT CONNECT ON DATABASE brewmdm_test TO brewmdm_receipt_maintenance`); err != nil {
			t.Fatal("restore test-only receipt role failed")
		}
	}
	restored := false
	defer func() {
		if !restored {
			restore()
		}
	}()
	assertAbsent := func() {
		t.Helper()
		var exists bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='brewmdm_receipt_maintenance')`).Scan(&exists); err != nil || exists {
			t.Fatal("missing-role proof unexpectedly has a job LOGIN")
		}
	}
	assertAbsent()
	err := appschema.Apply(ctx, h.MigrationPool(), target)
	assertAbsent()
	var missingRole *pgconn.PgError
	if !errors.As(err, &missingRole) || missingRole.Code != "42704" || !strings.Contains(missingRole.Message, "brewmdm_receipt_maintenance") {
		t.Fatalf("migration must fail on the missing LOGIN prerequisite, got %v", err)
	}
	var digest string
	if err := h.AdminPool().QueryRow(ctx, `SELECT digest FROM brewmdm_schema_state WHERE singleton`).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	if digest != prior.HexDigest() {
		t.Fatal("failed migration changed ledger state")
	}
	restore()
	restored = true
	fpApply(ctx, t, h, target)
	if !bytes.Equal(fpCatalogFingerprint(ctx, t, h), fresh) {
		t.Fatal("115→116 catalogue differs from fresh116")
	}
	var n int
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_update_latest_resolve_receipts`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("migration changed retained response: %d %v", n, err)
	}
	var definition string
	if err := h.AdminPool().QueryRow(ctx, `SELECT pg_get_functiondef('public.prune_mdm_update_latest_resolve_receipts(integer)'::regprocedure)`).Scan(&definition); err != nil {
		t.Fatal(err)
	}
	// This reconciliation is against the generated protocol authority, not a
	// local default asserted against itself. Behavioral pruning tests also run.
	for _, want := range []string{fmtReceiptLimit("secs => ", limits.RetentionMaintenanceV1TransientStateRetentionSeconds), fmtReceiptLimit("p_limit < ", limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum), fmtReceiptLimit("p_limit > ", limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum)} {
		if !strings.Contains(definition, want) {
			t.Fatalf("SQL drifted from pinned maintenance bounds: missing %s", want)
		}
	}
}
func fmtReceiptLimit(prefix string, value uint64) string { return prefix + fmt.Sprint(value) }
