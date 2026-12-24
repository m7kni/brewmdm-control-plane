package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAppsBooksRegistrationMigration125PreservesExistingCatalogueUnits(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	source := currentSchemaCached(t)
	index := -1
	for i, step := range source.Steps {
		if step.ID == "125" {
			index = i
			break
		}
	}
	if index < 1 || source.Steps[index-1].ID != "124" {
		t.Fatal("registration migration does not extend migration 124")
	}
	prior := fpSnapshotSource(t, source, index)
	const predecessor = "fe014a91c7257658949ca994bd50b275494591a7e9c557ebfcd4d949e18d0d6b"
	if prior.HexDigest() != predecessor {
		t.Fatal("registration migration has an unexpected predecessor")
	}
	target := source
	if index+1 < len(source.Steps) {
		target = fpSnapshotSource(t, source, index+1)
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	unit := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info)
		VALUES($1,'migration125-library','{"id":"service","name":"BrewMDM","metadata":"instance"}')`, unit); err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated registration schema differs from a fresh install")
	}
	var units, intents, dispatches int
	err := h.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM mdm_apps_books_units WHERE id=$1 AND library_uid='migration125-library'),
		(SELECT count(*) FROM mdm_apps_books_registration_intents),
		(SELECT count(*) FROM mdm_apps_books_registration_dispatches)`, unit).Scan(&units, &intents, &dispatches)
	if err != nil || units != 1 || intents != 0 || dispatches != 0 {
		t.Fatalf("migration changed existing registration state: units=%d intents=%d dispatches=%d err=%v", units, intents, dispatches, err)
	}
}

func TestAppsBooksRegistrationMigration126PreservesPendingDispatch(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	source := currentSchemaCached(t)
	index := -1
	for i, step := range source.Steps {
		if step.ID == "126" {
			index = i
			break
		}
	}
	if index < 1 || source.Steps[index-1].ID != "125" {
		t.Fatal("registration recovery migration does not extend migration 125")
	}
	prior := fpSnapshotSource(t, source, index)
	target := source
	if index+1 < len(source.Steps) {
		target = fpSnapshotSource(t, source, index+1)
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	unit, dispatch := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_apps_books_registration_intents(unit_id,instance_id,library_uid,candidate_sha256)
		VALUES($1,$2,'migration126-library',$3)`, unit, uuid.New(), bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_apps_books_registration_dispatches(id,unit_id,actor_user_id,browser_session_id,operation,admitted_at)
		VALUES($1,$2,$3,$4,'claim',clock_timestamp())`, dispatch, unit, uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated recovery schema differs from a fresh install")
	}
	var generation int64
	var candidate []byte
	err := h.ApplicationPool().QueryRow(ctx, `SELECT candidate_generation,recovered_candidate_sha256
		FROM mdm_apps_books_registration_dispatches WHERE id=$1 AND unit_id=$2 AND provider_verified_at IS NULL AND activated_at IS NULL`,
		dispatch, unit).Scan(&generation, &candidate)
	if err != nil || generation != 0 || candidate != nil {
		t.Fatalf("migration lost pending claim or changed its candidate generation: %v", err)
	}
}
