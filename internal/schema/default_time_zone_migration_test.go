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
	defaultTimeZoneStep        = "292"
	defaultTimeZonePredecessor = "eb3db195648148d47407bbe2f1bcf5deb28295a5a96352e6ae50e387cc981765"
)

// The default time zone (#4536) is for enrolments after the upgrade: every
// iPhone and iPad already enrolled counts as decided.
func TestDefaultTimeZoneMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == defaultTimeZoneStep })
	if index < 1 || current.Steps[index].FromDigest != defaultTimeZonePredecessor {
		t.Fatalf("missing default time zone transition %s", defaultTimeZoneStep)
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

	seed := func(channel, platform, family string, ade bool) (uuid.UUID, uuid.UUID) {
		t.Helper()
		enrolment, generation := uuid.New(), uuid.New()
		if err := pgx.BeginFunc(ctx, h.AdminPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES($1,$2,$3,$4)`, channel, platform, family, generation); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,ade)
 VALUES($1,$2,$2,'device','topic','magic','00',true,1,$3)`, enrolment, channel, ade)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return enrolment, generation
	}
	phone, generation := seed("phone", "ios", "iPhone", true)
	seed("mac", "macos", "Mac", true)
	seed("manual-phone", "ios", "iPhone", false)

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	var rows int
	var decided bool
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*),bool_and(enrolment_id=$1 AND authentication_generation=$2 AND time_zone IS NULL AND queue_id IS NULL)
 FROM mdm_enrolment_time_zones`, phone, generation).Scan(&rows, &decided); err != nil || rows != 1 || !decided {
		t.Fatalf("decided enrolments = %d (the enrolled phone alone: %v), err=%v", rows, decided, err)
	}
}
