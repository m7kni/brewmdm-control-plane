package schema_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const appSigningTeamStep = "308"

// A reading stored before the upgrade stays, and names no team (#4845).
func TestAppSigningTeamMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == appSigningTeamStep })
	if index < 1 {
		t.Fatalf("missing transition %s", appSigningTeamStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	const row = `INSERT INTO mdm_app_reporting(enrolment_id,item_id,scope_id,binding,issued_at,sampled_at,observed_at,fact,sample_digest)
 VALUES(gen_random_uuid(),gen_random_uuid(),$1,sha256('binding'::bytea),now(),now(),now(),'detected',sha256('sample'::bytea))`
	scope := uuid.New()
	if err := alone(t, h, row, scope); err != nil {
		t.Fatal(err)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	var kept bool
	if err := h.AdminPool().QueryRow(ctx, `SELECT fact='detected' AND installed_team IS NULL FROM mdm_app_reporting WHERE scope_id=$1`, scope).Scan(&kept); err != nil || !kept {
		t.Fatalf("the earlier reading was not kept without a team: %v, %v", kept, err)
	}
	const set = `UPDATE mdm_app_reporting SET installed_team=$2 WHERE scope_id=$1`
	if err := alone(t, h, set, scope, "ABCDE12345"); err != nil {
		t.Fatal(err)
	}
	for _, team := range []string{"", "unsigned", "abcde12345", "ABCDE123456"} {
		if err := alone(t, h, set, scope, team); err == nil {
			t.Errorf("the team %q was stored", team)
		}
	}
	if err := alone(t, h, `UPDATE mdm_app_reporting SET sampled_at=NULL,observed_at=NULL,fact=NULL,sample_digest=NULL WHERE scope_id=$1`, scope); err == nil {
		t.Error("a team was kept without its sample")
	}
}
