package schema_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestFileVaultAlarmRetentionMigrationAddsOnlyDelete(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "119" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "118" {
		t.Fatal("missing exact retention predecessor")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index].FromDigest || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("noncontiguous retention migration")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	requireDenied := func(query string) {
		t.Helper()
		_, err := h.ApplicationPool().Exec(ctx, query)
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != "42501" {
			t.Fatalf("want insufficient_privilege, got %v", err)
		}
	}
	proveGrants := func() {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_filevault_rotation_alarms WHERE false`); err != nil {
			t.Fatal(err)
		}
		requireDenied(`UPDATE mdm_filevault_rotation_alarms SET recorded_at=clock_timestamp() WHERE false`)
		var publicPrivilege bool
		if err := h.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE c.oid='mdm_filevault_rotation_alarms'::regclass AND a.grantee=0)`).Scan(&publicPrivilege); err != nil || publicPrivilege {
			t.Fatalf("PUBLIC alarm privilege=%v err=%v", publicPrivilege, err)
		}
	}
	proveGrants()
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	// Actual PostgreSQL authority RED on immutable118, not a metadata proxy.
	requireDenied(`DELETE FROM mdm_filevault_rotation_alarms WHERE false`)
	requireDenied(`UPDATE mdm_filevault_rotation_alarms SET recorded_at=clock_timestamp() WHERE false`)
	fpApply(ctx, t, h, target)
	proveGrants()
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("fresh/upgrade catalogue mismatch: %x versus %x", got, fresh)
	}
}
