package schema_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const (
	patcherTitleStep        = "295"
	patcherTitlePredecessor = "a2c18564088dfe23c797c449504f6aed0493b68a8eb50155cd493b01eb4900bc"
)

// The upgrade (#1707) keeps a claim that was already ending. It can then end
// only for a reason that the database can check.
func TestPatcherTitleActivationMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == patcherTitleStep })
	if index < 1 || current.Steps[index].FromDigest != patcherTitlePredecessor {
		t.Fatalf("missing patcher title activation transition %s", patcherTitleStep)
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

	enrolment, generation, delivery := uuid.New(), uuid.New(), uuid.New()
	if err := pgx.BeginFunc(ctx, h.AdminPool(), func(tx pgx.Tx) error {
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`SET LOCAL session_replication_role = replica`, nil},
			{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES('mac','macos','Mac',$1)`, []any{generation}},
			{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
 VALUES($1,'mac','mac','device','topic','magic','00',true,1)`, []any{enrolment}},
			{`INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,bundle_identifier,expected_version,patcher_publication,patcher_generation,patcher_assignment_id,requested_at)
 VALUES($1,$2,gen_random_uuid()::text,'https://example.test/manifest','manifest','https://example.test/pkg',sha256('installer'::bytea),9,'com.example.patcher','160',1,$3,gen_random_uuid(),now())`, []any{delivery, enrolment, generation}},
			{`INSERT INTO third_party_patcher_enrolment_title_claims(id,enrolment_id,item_id,authentication_generation,epoch,publication,catalogue_release,patcher_label,install_mode,expected_target_version,state,claimed_at,stop_requested_at,installer_delivery_id)
 VALUES(gen_random_uuid(),$1,gen_random_uuid(),$2,gen_random_uuid(),1,'4.1.0-160','example','update','2.0','stopping',now(),now(),$3)`, []any{enrolment, generation, delivery}},
		} {
			if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	const release = `UPDATE third_party_patcher_enrolment_title_claims SET state='released',released_at=clock_timestamp(),release_reason=$2 WHERE enrolment_id=$1`
	for _, reason := range []string{"restrictions-restored", "enrolment-reset"} {
		if _, err := h.AdminPool().Exec(ctx, release, enrolment, reason); err == nil {
			t.Fatalf("the claim ended as %s without its evidence", reason)
		}
	}
	// No title preferences were ever sent to this Mac.
	if tag, err := h.AdminPool().Exec(ctx, release, enrolment, "profile-superseded"); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("release of a title that never started: %v, %s", err, tag)
	}
}
