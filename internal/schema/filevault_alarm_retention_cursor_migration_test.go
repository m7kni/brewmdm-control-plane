package schema_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestFileVaultAlarmRetentionCursorMigration(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "123" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "122" {
		t.Fatal("missing exact retention cursor predecessor")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index].FromDigest || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("noncontiguous retention cursor migration")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	requireDenied := func(query string) {
		t.Helper()
		_, err := h.ApplicationPool().Exec(ctx, query)
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != "42501" {
			t.Fatalf("%s: want insufficient_privilege, got %v", query, err)
		}
	}
	proveCursor := func() {
		t.Helper()
		var rows int
		var start bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*),bool_and(recorded_at IS NULL AND alarm_id IS NULL) FROM mdm_filevault_rotation_alarm_retention_cursor`).Scan(&rows, &start); err != nil || rows != 1 || !start {
			t.Fatalf("cursor rows=%d start=%v err=%v", rows, start, err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_filevault_rotation_alarm_retention_cursor SET recorded_at=NULL,alarm_id=NULL WHERE singleton`); err != nil {
			t.Fatal(err)
		}
		requireDenied(`INSERT INTO mdm_filevault_rotation_alarm_retention_cursor(singleton) VALUES(true)`)
		requireDenied(`DELETE FROM mdm_filevault_rotation_alarm_retention_cursor WHERE false`)
		requireDenied(`UPDATE mdm_filevault_rotation_alarm_retention_cursor SET singleton=true WHERE false`)
		var indexed bool
		if err := h.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE tablename='mdm_filevault_rotation_alarms' AND indexname='mdm_filevault_rotation_alarms_retention_idx')`).Scan(&indexed); err != nil || !indexed {
			t.Fatalf("retention index present=%v err=%v", indexed, err)
		}
	}
	proveCursor()
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	// Actual PostgreSQL RED on immutable 122: the cursor does not exist.
	if _, err := h.ApplicationPool().Exec(ctx, `SELECT 1 FROM mdm_filevault_rotation_alarm_retention_cursor`); err == nil {
		t.Fatal("retention cursor present before migration 123")
	}
	fpApply(ctx, t, h, target)
	proveCursor()
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("fresh/upgrade catalogue mismatch: %x versus %x", got, fresh)
	}
}
