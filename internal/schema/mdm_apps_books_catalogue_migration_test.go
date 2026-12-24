package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 061 starts at the exact 060 schema, adds only the catalogue asset
// observation store, keeps every registered Apps and Books unit, and backfills
// nothing: an existing library reads as having no observation.
func TestAppsCatalogueMigration061ExtendsExact060WithoutBackfill(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "061" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "060" {
		t.Fatal("061 requires immutable 060 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const predecessor = "15ec11ca795ee5db428bd41ab2f6bbdc7312df8d6246071e1da9b148a491e525"
	if prior.HexDigest() != predecessor || current.Steps[index-1].ToDigest != predecessor || current.Steps[index].FromDigest != predecessor || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("061 predecessor is not the exact 060 schema")
	}
	if bytes.Contains(prior.SQL, []byte("mdm_apps_books_catalogue_")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE mdm_apps_books_catalogue_asset_observations")) {
		t.Fatal("061 is not the catalogue observation step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	unit := uuid.New()
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'migration061-library','{"id":"service","name":"BrewMDM","metadata":"instance"}')`, unit); err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 061 catalog differs from a fresh install")
	}
	var units, observations, snapshots, rows int
	err = h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_apps_books_units WHERE id=$1 AND library_uid='migration061-library'),
 (SELECT count(*) FROM mdm_apps_books_catalogue_asset_observations),(SELECT count(*) FROM mdm_apps_books_catalogue_snapshots),(SELECT count(*) FROM mdm_apps_books_catalogue_rows)`, unit).Scan(&units, &observations, &snapshots, &rows)
	if err != nil || units != 1 || observations != 0 || snapshots != 0 || rows != 0 {
		t.Fatalf("061 lost a unit or backfilled an observation: units=%d observations=%d snapshots=%d rows=%d err=%v", units, observations, snapshots, rows, err)
	}
	for _, statement := range []string{
		`UPDATE mdm_apps_books_catalogue_snapshots SET recorded_at=clock_timestamp()`,
		`UPDATE mdm_apps_books_catalogue_rows SET available_count=0`,
		`DELETE FROM mdm_apps_books_catalogue_rows`,
		`DELETE FROM mdm_apps_books_catalogue_asset_observations`,
	} {
		if _, err = h.ApplicationPool().Exec(ctx, statement); err == nil {
			t.Fatalf("application role may run %q", statement)
		}
	}
}
