package schema_test

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// #4124: an explicit ADE beta minimum is stored only on an active Mac require
// choice, as a complete version and build pair the application may insert but
// never edit in place.
func TestADEBetaMinimumMigration282(t *testing.T) {
	const predecessor = "25663a781a7ab6984408b1dc8fdeefb551804967900f6163887db4d189b60b66"
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "282" })
	if index < 1 || current.Steps[index-1].ID != "281" || current.Steps[index].FromDigest != predecessor {
		t.Fatal("missing ADE beta minimum transition from 281 to 282")
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	migration, app := h.MigrationPool(), h.ApplicationPool()
	existing := uuid.New()
	mustExec(ctx, t, migration, `INSERT INTO mdm_beta_publication_choices(id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period,policy_mode)
 VALUES($1,'fixture-server',$2,'FIXTURESERIAL0','fixture-profile','macOS','fixture-period','require')`, existing, uuid.New())
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)

	var version, build *string
	if err := app.QueryRow(ctx, `SELECT minimum_os_version, minimum_build_version FROM mdm_beta_publication_choices WHERE id=$1`, existing).Scan(&version, &build); err != nil || version != nil || build != nil {
		t.Fatalf("existing require choice gained a minimum (%v)", err)
	}
	const insert = `INSERT INTO mdm_beta_publication_choices(id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period,policy_mode,minimum_os_version,minimum_build_version)
 VALUES($1,'fixture-server',$2,$3,$4,$5,$6,$7,$8,$9)`
	type row struct {
		serial, os, mode string
		version, build   any
		code             string
	}
	saved := uuid.New()
	for i, tc := range []row{
		{"FIXTURESERIAL1", "macOS", "require", "28.0", "27A301a", ""},
		{"FIXTURESERIAL2", "macOS", "require", nil, nil, ""},
		{"FIXTURESERIAL3", "macOS", "offer", "28.0", "27A301a", "23514"},
		{"FIXTURESERIAL4", "iOS", "require", "28.0", "27A301a", "23514"},
		{"FIXTURESERIAL5", "macOS", "disallow", "28.0", "27A301a", "23514"},
		{"FIXTURESERIAL6", "macOS", "require", "28.0", nil, "23514"},
		{"FIXTURESERIAL7", "macOS", "require", nil, "27A301a", "23514"},
		{"FIXTURESERIAL8", "macOS", "require", "28.01", "27A301a", "23514"},
		{"FIXTURESERIAL9", "macOS", "require", "28.0", "27a301", "23514"},
	} {
		id := uuid.New()
		if i == 0 {
			id = saved
		}
		var profile, period, revision any = "fixture-profile", "fixture-period", uuid.New()
		if tc.mode == "disallow" {
			profile, period, revision = nil, nil, nil
		}
		_, err := app.Exec(ctx, insert, id, revision, tc.serial, profile, tc.os, period, tc.mode, tc.version, tc.build)
		constraint := ""
		if tc.code != "" {
			constraint = "mdm_beta_publication_choices_minimum_check"
		}
		if tc.code == "" && err != nil {
			t.Errorf("%s %s insert: %v", tc.serial, tc.mode, err)
			continue
		}
		if tc.code != "" {
			requireReaderSetError(t, tc.serial+" "+tc.mode+" insert", err, tc.code, constraint, "")
		}
	}
	if err := app.QueryRow(ctx, `SELECT minimum_os_version, minimum_build_version FROM mdm_beta_publication_choices WHERE id=$1`, saved).Scan(&version, &build); err != nil || version == nil || *version != "28.0" || build == nil || *build != "27A301a" {
		t.Fatalf("saved minimum did not read back (%v)", err)
	}
	// A change is a replacement choice, never an edit of the stored pair.
	_, err := app.Exec(ctx, `UPDATE mdm_beta_publication_choices SET minimum_os_version='29.0' WHERE id=$1`, saved)
	requireReaderSetError(t, "app minimum edit", err, "42501", "", "")
}
